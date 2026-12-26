// SPDX-License-Identifier: AGPL-3.0-or-later

// Package proxy is the secretkeeper HTTP handler: it authenticates the agent,
// matches the request against the rules, injects secrets, forwards the
// request and cleans up the response.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/gitproto"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// overrideHeaders let some upstream frameworks change the method or path
// after the rule check; they never reach the upstream.
var overrideHeaders = []string{
	"X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "X-Original-Url", "X-Rewrite-Url",
}

// RequestIDHeader carries the request id back to the agent (never
// upstream).
const RequestIDHeader = "X-Secretkeeper-Request-Id"

// Options for a Server.
type Options struct {
	// RootCAs replaces the system roots for rules without ca_file (tests).
	RootCAs *x509.CertPool
	// EgressPrivateCIDRs allows private CONNECT targets (tests only).
	EgressPrivateCIDRs []netip.Prefix
	// EgressHosts gives CONNECT host names a fixed address instead of a
	// DNS lookup (tests only: the tests need no DNS).
	EgressHosts map[string]netip.Addr
	// ClientHelloTimeout replaces how long a tunnel waits for the
	// client's TLS ClientHello (tests); zero means 10 seconds.
	ClientHelloTimeout time.Duration
}

// tunnelIdleTimeout is how long a tunnel or WebSocket may be without
// traffic in either direction (listen.tunnel_idle_seconds): it holds a
// slot of its agent.
func (server *Server) tunnelIdleTimeout() time.Duration {
	return server.state.configuration.Listen.TunnelIdle
}

// responseIdleTimeout is how long an upstream may stay silent in the
// middle of a response body (listen.response_idle_seconds). A stream has
// no total timeout; an upstream that is silent for as long as it may take
// for the header is gone.
func (server *Server) responseIdleTimeout() time.Duration {
	return server.state.configuration.Listen.ResponseIdle
}

// Server is the proxy handler for one configuration, fixed at New.
type Server struct {
	logger       *logging.Logger
	metrics      *metrics.Registry
	options      Options
	ownAddresses []netip.Addr
	state        *configurationState // fixed at New, no reload
	// limiter counts open requests per agent.
	limiter concurrencyLimiter
	// rates meters the requests of each agent.
	rates rateLimiter
	// connections tracks hijacked connections and handlers for Shutdown.
	connections connectionTracker
}

type configurationState struct {
	configuration *config.Config
	rules         map[*config.Rule]*ruleRuntime // lookup only
	egress        *net.Dialer
}

type ruleRuntime struct {
	transport     *http.Transport
	redaction     *redact.Set
	injectedQuery []string // injected query parameters
	credentials   credentialPolicy
}

// New returns a Server for configuration. A changed configuration needs
// a restart; there is no reload.
func New(logger *logging.Logger, registry *metrics.Registry, configuration *config.Config, options Options) *Server {
	server := &Server{logger: logger, metrics: registry, options: options, ownAddresses: ownAddresses()}
	agentNames := make([]string, 0, len(configuration.Agents))
	for _, agent := range configuration.Agents {
		agentNames = append(agentNames, agent.Name)
	}
	server.limiter = newConcurrencyLimiter(agentNames)
	server.rates = newRateLimiter(agentNames)
	state := &configurationState{
		configuration: configuration,
		rules:         map[*config.Rule]*ruleRuntime{},
		egress:        newDialer(options.EgressPrivateCIDRs, server.ownAddresses),
	}
	// Every response is scanned for every secret: a rule without a secret
	// on the same host may still answer with one another rule sends there.
	redaction := redactSet(configuration)
	for _, rule := range configuration.Rules {
		state.rules[rule] = &ruleRuntime{
			transport:     newTransport(rule, server.ownAddresses, options.RootCAs, registry, configuration.Listen.ResponseIdle),
			redaction:     redaction,
			injectedQuery: injectedQuery(rule),
			credentials:   newCredentialPolicy(rule),
		}
	}
	server.state = state
	return server
}

// requestDetails collects what the access line reports.
type requestDetails struct {
	requestID            string
	start                time.Time
	source               string // address the request came from
	agent                string
	rule                 string
	method               string
	requestTarget        target.Target
	logPath              string
	upstreamMilliseconds int64
	requestBody          *countingReader
	responseRecorder     *recorder
	denied               bool
	// retryAfterSeconds is the Retry-After of a 429; at least 1.
	retryAfterSeconds int
	// ruleTrace says rule by rule why the request is denied; only set
	// while the security class logs at debug level.
	ruleTrace []slog.Attr
	// cancelUpstream ends the upstream request (idle timeout).
	cancelUpstream context.CancelCauseFunc
}

func (details *requestDetails) attributes() []slog.Attr {
	attributes := []slog.Attr{slog.String("request_id", details.requestID), slog.String("method", details.method)}
	if details.source != "" {
		attributes = append(attributes, slog.String("source", details.source))
	}
	if details.agent != "" {
		attributes = append(attributes, slog.String("agent", details.agent))
	}
	if details.rule != "" {
		attributes = append(attributes, slog.String("rule", details.rule))
	}
	if details.requestTarget.Host != "" {
		attributes = append(attributes, slog.String("scheme", details.requestTarget.Scheme),
			slog.String("host", details.requestTarget.Host), slog.Int("port", details.requestTarget.Port))
		path := details.requestTarget.Path
		if details.logPath != "" {
			path = details.logPath
		}
		if path != "" {
			attributes = append(attributes, slog.String("path", path))
		}
		if keys := target.QueryKeys(details.requestTarget.RawQuery); len(keys) > 0 {
			attributes = append(attributes, slog.Any("query_keys", keys))
		}
	}
	return attributes
}

// closing returns the attributes of the access line that ends a request:
// what the request was, the status it ended with, what the caller adds,
// and how long it took.
func (details *requestDetails) closing(status int, extra ...slog.Attr) []slog.Attr {
	attributes := append(details.attributes(), slog.Int("status", status))
	attributes = append(attributes, extra...)
	return append(attributes, slog.Int64("duration_ms", time.Since(details.start).Milliseconds()))
}

// byteCounts returns the attributes for the bytes that came from the
// client and the bytes that went to it.
func byteCounts(bytesIn, bytesOut int64) []slog.Attr {
	return []slog.Attr{slog.Int64("bytes_in", bytesIn), slog.Int64("bytes_out", bytesOut)}
}

// maximumPathArea bounds the path area in keys and summary lines.
const maximumPathArea = 64

// pathArea is the part of the path that repeated denials are grouped by:
// its first two segments, or the matched pattern where the rule logs only
// that (log_path: prefix).
func (details *requestDetails) pathArea() string {
	switch {
	case details.logPath != "":
		return details.logPath
	case details.requestTarget.Path == "":
		return ""
	}
	segments := details.requestTarget.Segments
	area := "/" + strings.Join(segments[:min(len(segments), 2)], "/")
	return area[:min(len(area), maximumPathArea)]
}

// denialGroup describes a denial for the summary of repeated ones: the
// key they are counted by, the coarse group (agent, reason) and the detail
// of the key. Denials count together when the agent (or, while none is
// known, the source address), the target, the reason and the area of the
// path are the same. So an agent that tries one path after another leaves
// lines for each area, not ten lines for the whole host.
func (details *requestDetails) denialGroup(reason string) (key string, group, detail []slog.Attr) {
	group = []slog.Attr{slog.String("reason", reason)}
	key = details.agent
	if details.agent != "" {
		group = append(group, slog.String("agent", details.agent))
	} else {
		// Agent names have no space: no clash with one.
		key = "source " + details.source
		detail = append(detail, slog.String("source", details.source))
	}
	key += "|" + reason
	if details.requestTarget.Host != "" {
		area := details.pathArea()
		key += "|" + details.requestTarget.Authority() + "|" + area
		detail = append(detail, slog.String("host", details.requestTarget.Host), slog.Int("port", details.requestTarget.Port))
		if area != "" {
			detail = append(detail, slog.String("path_area", area))
		}
	}
	return key, group, detail
}

// ServeHTTP implements http.Handler.
func (server *Server) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	server.connections.handlers.Add(1)
	defer server.connections.handlers.Add(-1)
	details := &requestDetails{requestID: logging.NewRequestID(), start: time.Now(), method: request.Method}
	details.responseRecorder = &recorder{ResponseWriter: responseWriter, connections: &server.connections, idleTimeout: server.tunnelIdleTimeout()}
	details.requestBody = &countingReader{source: request.Body}
	request.Body = details.requestBody
	responseWriter = details.responseRecorder
	responseWriter.Header().Set(RequestIDHeader, details.requestID)
	source, validSource := SourceAddress(request.RemoteAddr)
	if validSource {
		details.source = source.String()
	}

	state := server.state
	if !server.logger.Healthy() {
		// Fail-closed: without a working audit log nothing is forwarded.
		// The probe line tells whether the log works again.
		if logError := server.logger.Log(logging.Security, slog.LevelWarn, "security.log_recovered", "log writable again after a write error", details.attributes()...); logError != nil {
			writeErrorResponse(responseWriter, http.StatusServiceUnavailable, "log_unavailable", "proxy cannot log, request refused")
			return
		}
	}

	// Agent identity.
	identity := auth.Identify(request.Header, state.configuration.Agents)
	switch {
	case !identity.Found:
		server.deny(responseWriter, details, http.StatusProxyAuthRequired, "security.auth_missing", "auth_missing", "no agent token")
		return
	case identity.Agent == nil:
		server.deny(responseWriter, details, http.StatusProxyAuthRequired, "security.auth_invalid", "auth_invalid", "unknown agent token")
		return
	}
	details.agent = identity.Agent.Name
	if !validSource || !identity.Agent.AllowsSource(source) {
		server.deny(responseWriter, details, http.StatusProxyAuthRequired, "security.source_mismatch", "source_mismatch", "token used from a source address that is not allowed")
		return
	}

	// Every request with a valid token counts against the rate, whatever
	// becomes of it: denials cost a log line as well.
	if admitted, retryAfterSeconds := server.rates.admit(identity.Agent.Name, identity.Agent.MaxRequestsPerMinute, details.start); !admitted {
		details.retryAfterSeconds = retryAfterSeconds
		server.deny(responseWriter, details, http.StatusTooManyRequests, "security.limit_exceeded", "rate_limit", "too many requests per minute for this agent",
			slog.Int("limit", identity.Agent.MaxRequestsPerMinute), slog.Int("retry_after", retryAfterSeconds))
		return
	}
	if !server.limiter.acquire(identity.Agent.Name, identity.Agent.MaxConcurrentRequests) {
		server.deny(responseWriter, details, http.StatusTooManyRequests, "security.limit_exceeded", "concurrency_limit", "too many open requests for this agent",
			slog.Int("limit", identity.Agent.MaxConcurrentRequests))
		return
	}
	defer server.limiter.release(identity.Agent.Name)

	if request.Method == "TRACE" || request.Method == "TRACK" {
		// TRACE echoes the request, injected secrets included, in a body
		// type that is not text; never forwarded.
		server.deny(responseWriter, details, http.StatusForbidden, "security.no_rule", "method_not_allowed", "TRACE and TRACK are never forwarded")
		return
	}
	if request.Method == http.MethodConnect {
		server.serveConnect(responseWriter, request, state, details)
		return
	}

	requestTarget, parseError := target.Parse(request.RequestURI)
	if parseError != nil {
		var targetError *target.Error
		reason := "bad_target"
		if errors.As(parseError, &targetError) {
			reason = targetError.Reason
		}
		server.deny(responseWriter, details, http.StatusBadRequest, "security.bad_target", reason, "request target not in proxy form or not normalized")
		return
	}
	details.requestTarget = requestTarget

	ruleRequest := config.Request{Agent: details.agent, Method: request.Method, Target: requestTarget}
	match, denyReason := state.configuration.Match(ruleRequest)
	if match == nil {
		detail := "no rule allows this request"
		switch denyReason {
		case config.DenyConflict:
			detail = "two rules match equally"
		case config.DenyShadowed:
			detail = "the host has rules of its own that do not allow this; wildcard rules do not apply to it"
		}
		if server.logger.Enabled(logging.Security, slog.LevelDebug) {
			details.ruleTrace = ruleTrace(state.configuration.Explain(ruleRequest))
		}
		server.deny(responseWriter, details, http.StatusForbidden, "security.no_rule", denyReason, detail)
		return
	}
	details.rule = match.Rule.ID
	if match.Rule.LogPathPrefix {
		details.logPath = match.Prefix
	}
	if match.Rule.UsesSecret() && !requestTarget.Secure() {
		server.deny(responseWriter, details, http.StatusForbidden, "security.plain_with_secret", "plain_with_secret", "secrets are only sent over TLS")
		return
	}

	if upgrades := request.Header.Values("Upgrade"); len(upgrades) > 0 {
		// Only WebSocket upgrades; other protocols (h2c, TLS upgrade,
		// custom) would leave the checked HTTP path. The scheme in the
		// proxy URL may be https as well as wss: clients that derive the
		// WebSocket URL from an HTTP base URL keep its path, and a rule for
		// an https target covers wss anyway.
		if len(upgrades) > 1 || !strings.EqualFold(strings.TrimSpace(upgrades[0]), "websocket") {
			server.deny(responseWriter, details, http.StatusForbidden, "security.upgrade_denied", "upgrade_denied", "only WebSocket upgrades are allowed")
			return
		}
		// After the 101 the bytes pass in both directions without being
		// read, so no response is scanned for secrets there. The rule that
		// handles the request has to allow that itself.
		if !match.Rule.WebSocket {
			server.deny(responseWriter, details, http.StatusForbidden, "security.upgrade_denied", "websocket_not_allowed", "the rule does not allow WebSockets")
			return
		}
	}

	if match.GitOperation == gitproto.ReceivePack {
		if !server.checkPush(responseWriter, request, match, details) {
			return
		}
	}

	server.forward(responseWriter, request, state, state.rules[match.Rule], match.Rule, details, identity.Header)
}

// checkPush reads the ref updates of a push and rejects refs the rule
// does not allow. The body is restored for forwarding.
func (server *Server) checkPush(responseWriter http.ResponseWriter, request *http.Request, match *config.Match, details *requestDetails) bool {
	// Every coding of every Content-Encoding line: an upstream that unpacks
	// the body would read other commands than the ones checked here.
	for _, contentEncoding := range request.Header.Values("Content-Encoding") {
		for _, coding := range strings.Split(contentEncoding, ",") {
			if coding = strings.TrimSpace(coding); coding != "" && !strings.EqualFold(coding, "identity") {
				server.deny(responseWriter, details, http.StatusForbidden, "security.git_ref_denied", "push_encoded", "compressed push requests cannot be checked")
				return false
			}
		}
	}
	push, readError := gitproto.ReadCommands(request.Body)
	if readError != nil {
		server.deny(responseWriter, details, http.StatusForbidden, "security.git_ref_denied", "push_unreadable", "push commands could not be read")
		return false
	}
	for _, update := range push.Updates {
		if !match.Rule.Git.AllowsReference(update.Reference) {
			server.deny(responseWriter, details, http.StatusForbidden, "security.git_ref_denied", "ref_not_allowed", "push to a ref that is not allowed", slog.String("ref", update.Reference))
			return false
		}
	}
	// Forges act on push options (merge requests, CI variables, repository
	// settings), so the refs alone do not say what a push does.
	for _, option := range push.Options {
		if !match.Rule.Git.AllowsPushOption(option) {
			name, _, _ := strings.Cut(option, "=")
			server.deny(responseWriter, details, http.StatusForbidden, "security.git_ref_denied", "push_option_not_allowed", "push with an option the rule does not list",
				slog.String("option", name[:min(len(name), maximumLoggedOption)]))
			return false
		}
	}
	request.Body = &joinedBody{Reader: io.MultiReader(bytes.NewReader(push.Consumed), request.Body), closer: request.Body}
	return true
}

// maximumLoggedOption bounds the name of a refused push option in the log;
// its value is not logged.
const maximumLoggedOption = 100

type joinedBody struct {
	io.Reader
	closer io.Closer
}

func (body *joinedBody) Close() error { return body.closer.Close() }

// deny logs a security line and an access line (unless suppressed) and
// answers with a generic JSON error.
func (server *Server) deny(responseWriter http.ResponseWriter, details *requestDetails, status int, event, reason, detail string, extra ...slog.Attr) {
	status, reason = server.logDenial(details, status, event, reason, detail, extra...)
	switch status {
	case http.StatusProxyAuthRequired:
		responseWriter.Header().Set("Proxy-Authenticate", `Basic realm="secretkeeper"`)
	case http.StatusTooManyRequests:
		// Clients that honour it back off instead of retrying at once.
		responseWriter.Header().Set("Retry-After", strconv.Itoa(max(details.retryAfterSeconds, 1)))
	}
	writeErrorResponse(responseWriter, status, reason, publicMessage(status))
}

// logDenial records a denial: metric, security line and access line
// (unless suppressed). It returns the status and reason to answer with;
// a failed security line turns them into 503 log_unavailable.
func (server *Server) logDenial(details *requestDetails, status int, event, reason, detail string, extra ...slog.Attr) (int, string) {
	details.denied = true
	server.metrics.Increment("secretkeeper_denied_total", "reason", reason)
	if key, group, keyDetail := details.denialGroup(reason); server.logger.AllowDenial(key, group, keyDetail...) {
		attributes := append(details.attributes(), slog.String("reason", reason), slog.String("detail", detail))
		attributes = append(attributes, extra...)
		logError := server.logger.Log(logging.Security, slog.LevelWarn, event, detail, attributes...)
		if logError != nil {
			status, reason = http.StatusServiceUnavailable, "log_unavailable"
		}
		if len(details.ruleTrace) > 0 {
			_ = server.logger.Log(logging.Security, slog.LevelDebug, "security.rule_trace", "why no rule allows the request", append(details.attributes(), details.ruleTrace...)...)
		}
		defer func() {
			_ = server.logger.Log(logging.Access, slog.LevelInfo, "access.denied", "request denied", details.closing(status, slog.String("reason", reason))...)
		}()
	}
	return status, reason
}

// maximumReportedNames bounds the names in one security.credential_dropped
// line; the agent chooses them.
const maximumReportedNames = 10

// reportDroppedCredentials logs which credentials of the client a rule
// with a secret did not forward: the names, never the values. Repeats are
// summarized like denials.
func (server *Server) reportDroppedCredentials(details *requestDetails, names []string) error {
	server.metrics.Increment("secretkeeper_credentials_dropped_total", "agent", details.agent, "rule", details.rule)
	group := []slog.Attr{slog.String("reason", "credential_dropped"), slog.String("agent", details.agent)}
	if !server.logger.AllowDenial(details.agent+"|"+details.rule+"|credential_dropped", group, slog.String("rule", details.rule)) {
		return nil
	}
	attributes := append(details.attributes(), slog.Any("names", names[:min(len(names), maximumReportedNames)]), slog.Int("count", len(names)))
	return server.logger.Log(logging.Security, slog.LevelWarn, "security.credential_dropped", "credential of the client not forwarded, the rule injects its own", attributes...)
}

func publicMessage(status int) string {
	switch status {
	case http.StatusProxyAuthRequired:
		return "agent authentication required"
	case http.StatusBadRequest:
		return "invalid proxy request target"
	case http.StatusForbidden:
		return "request not allowed by secretkeeper policy"
	case http.StatusTooManyRequests:
		return "too many requests for this agent"
	case http.StatusServiceUnavailable:
		return "proxy unavailable"
	case http.StatusGatewayTimeout:
		return "upstream timeout"
	default:
		return "upstream error"
	}
}

func writeErrorResponse(responseWriter http.ResponseWriter, status int, code, message string) {
	responseWriter.Header().Set("Content-Type", "application/json")
	responseWriter.Header().Set("Cache-Control", "no-store")
	responseWriter.WriteHeader(status)
	_ = json.NewEncoder(responseWriter).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

// forward sends the request upstream through the rule's transport.
func (server *Server) forward(responseWriter http.ResponseWriter, request *http.Request, state *configurationState, runtime *ruleRuntime, rule *config.Rule, details *requestDetails, tokenHeader string) {
	requestTarget := details.requestTarget
	server.metrics.Streams.Add(1)
	defer server.metrics.Streams.Add(-1)
	var upstreamStart time.Time
	dropHeaders, subprotocols, forwardedQuery, dropped := runtime.credentials.clientCredentials(request.Header, requestTarget.RawQuery, tokenHeader)
	if len(dropped) > 0 && server.reportDroppedCredentials(details, dropped) != nil {
		// Fail-closed, as for every security line that cannot be written.
		writeErrorResponse(responseWriter, http.StatusServiceUnavailable, "log_unavailable", publicMessage(http.StatusServiceUnavailable))
		return
	}

	defer func() {
		panicValue := recover()
		status := details.responseRecorder.status
		if panicValue != nil {
			status = 0 // aborted mid-stream
		}
		if details.denied { // logged by deny (SSRF found while dialing)
			if panicValue != nil {
				panic(panicValue)
			}
			return
		}
		server.metrics.Increment("secretkeeper_requests_total", "agent", details.agent, "rule", details.rule, "status", strconv.Itoa(status))
		server.metrics.RequestDuration.Observe(time.Since(details.start))
		bytesIn, bytesOut := details.requestBody.count.Load(), details.responseRecorder.bytes
		if hijacked := details.responseRecorder.hijacked; hijacked != nil { // WebSocket
			bytesIn += hijacked.read.Load()
			bytesOut += hijacked.written.Load()
		}
		_ = server.logger.Log(logging.Access, slog.LevelInfo, "access.forwarded", "request forwarded", append(details.closing(status, byteCounts(bytesIn, bytesOut)...),
			slog.Int64("upstream_ms", details.upstreamMilliseconds))...)
		if panicValue != nil {
			panic(panicValue)
		}
	}()

	// While the upstream class logs at debug level, how the request got
	// its connection is noted for the line upstream.connection.
	var connection *connectionTrace
	if server.logger.Enabled(logging.Upstream, slog.LevelDebug) {
		connection = &connectionTrace{}
	}
	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			outgoing := proxyRequest.Out
			outgoing.URL = &url.URL{
				Scheme:   requestTarget.HTTPScheme(),
				Host:     requestTarget.Authority(),
				Path:     requestTarget.Path,
				RawPath:  requestTarget.RawPath,
				RawQuery: forwardedQuery,
			}
			outgoing.Host = requestTarget.HostHeader()
			for name := range outgoing.Header {
				if len(name) > 6 && http.CanonicalHeaderKey(name[:6]) == "Proxy-" {
					outgoing.Header.Del(name)
				}
			}
			outgoing.Header.Del(tokenHeader)
			for _, overrideHeader := range overrideHeaders {
				outgoing.Header.Del(overrideHeader)
			}
			auth.StripTokens(outgoing.Header)
			for _, name := range dropHeaders {
				outgoing.Header.Del(name)
			}
			if len(subprotocols) > 0 {
				outgoing.Header.Set(subprotocolHeader, strings.Join(subprotocols, ", "))
			}
			inject(outgoing, rule)
			if !runtime.redaction.Empty() {
				// The body is scanned: gzip is the only encoding unpacked,
				// the agent gets it decoded. Ranges are not sent: a secret
				// fetched in pieces shorter than a pattern is not found.
				outgoing.Header.Set("Accept-Encoding", "gzip")
				outgoing.Header.Del("Range")
				outgoing.Header.Del("If-Range")
			}
			upstreamStart = time.Now()
		},
		Transport:     runtime.transport,
		BufferPool:    copyBuffers,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0), // its messages may contain URLs with secrets
		ModifyResponse: func(response *http.Response) error {
			upstreamDuration := time.Since(upstreamStart)
			details.upstreamMilliseconds = upstreamDuration.Milliseconds()
			server.metrics.UpstreamDuration.Observe(upstreamDuration)
			server.reportConnection(details, connection, response.Proto)
			return server.modifyResponse(response, state, runtime, rule, details)
		},
		ErrorHandler: func(errorResponseWriter http.ResponseWriter, _ *http.Request, upstreamFailure error) {
			if !upstreamStart.IsZero() {
				details.upstreamMilliseconds = time.Since(upstreamStart).Milliseconds()
			}
			server.reportConnection(details, connection, "")
			server.upstreamError(errorResponseWriter, details, upstreamFailure)
		},
	}
	// The upstream request ends with the client's, or when the upstream
	// stays silent in the middle of the body (see idleBody).
	upstreamContext, cancelUpstream := context.WithCancelCause(request.Context())
	defer cancelUpstream(nil)
	details.cancelUpstream = cancelUpstream
	if connection != nil {
		upstreamContext = httptrace.WithClientTrace(upstreamContext, connection.hooks())
	}
	reverseProxy.ServeHTTP(responseWriter, request.WithContext(upstreamContext))
}

// copyBuffers are the 32 KiB copy buffers of ReverseProxy and tunnels.
var copyBuffers = &bufferPool{}

type bufferPool struct{ pool sync.Pool }

func (buffers *bufferPool) Get() []byte {
	if buffer, found := buffers.pool.Get().(*[]byte); found {
		return *buffer
	}
	return make([]byte, 32<<10)
}

func (buffers *bufferPool) Put(buffer []byte) { buffers.pool.Put(&buffer) }

// recorder records the status and body size of the response.
type recorder struct {
	http.ResponseWriter
	status      int
	bytes       int64
	connections *connectionTracker
	hijacked    *countingConnection // WebSocket after 101
	idleTimeout time.Duration       // of the WebSocket
}

// Hijack hands ReverseProxy the connection for a WebSocket, counted for
// the access line and closed by Shutdown.
func (responseRecorder *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	connection, readWriter, hijackError := http.NewResponseController(responseRecorder.ResponseWriter).Hijack()
	if hijackError != nil {
		return nil, nil, hijackError
	}
	counted := &countingConnection{Conn: connection, connections: responseRecorder.connections, idleTimeout: responseRecorder.idleTimeout}
	counted.activity.touch()
	if !responseRecorder.connections.track(counted) {
		_ = connection.Close()
		return nil, nil, net.ErrClosed
	}
	responseRecorder.hijacked = counted
	return counted, readWriter, nil
}

// countingConnection is the agent's side of a WebSocket: it counts the
// bytes and ends the connection when neither direction carried anything
// for idleTimeout, like a tunnel (it holds a slot of the agent).
type countingConnection struct {
	net.Conn
	connections   *connectionTracker
	read, written atomic.Int64
	activity      tunnelActivity
	idleTimeout   time.Duration
}

func (connection *countingConnection) Read(buffer []byte) (int, error) {
	for {
		_ = connection.SetReadDeadline(time.Now().Add(connection.idleTimeout))
		count, readError := connection.Conn.Read(buffer)
		connection.read.Add(int64(count))
		if count > 0 {
			connection.activity.touch()
		}
		if count == 0 && errors.Is(readError, os.ErrDeadlineExceeded) && connection.activity.idleFor() < connection.idleTimeout {
			continue // the upstream was sending meanwhile
		}
		return count, readError
	}
}

func (connection *countingConnection) Write(data []byte) (int, error) {
	count, writeError := connection.Conn.Write(data)
	connection.written.Add(int64(count))
	if count > 0 {
		connection.activity.touch()
	}
	return count, writeError
}

func (connection *countingConnection) Close() error {
	connection.connections.untrack(connection)
	return connection.Conn.Close()
}

func (responseRecorder *recorder) WriteHeader(statusCode int) {
	if statusCode < 200 && statusCode != http.StatusSwitchingProtocols {
		// Informational responses (100, 103) are dropped: their headers
		// are not masked and the agent does not need them.
		return
	}
	if responseRecorder.status == 0 {
		responseRecorder.status = statusCode
	}
	responseRecorder.ResponseWriter.WriteHeader(statusCode)
}

func (responseRecorder *recorder) Write(data []byte) (int, error) {
	if responseRecorder.status == 0 {
		responseRecorder.status = http.StatusOK
	}
	written, writeError := responseRecorder.ResponseWriter.Write(data)
	responseRecorder.bytes += int64(written)
	return written, writeError
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (responseRecorder *recorder) Unwrap() http.ResponseWriter {
	return responseRecorder.ResponseWriter
}

// countingReader counts the request body bytes. The transport reads the
// body in its own goroutine and may still be reading when the upstream
// answered early, while the handler reads the count for the access line.
type countingReader struct {
	source io.ReadCloser
	count  atomic.Int64
}

func (reader *countingReader) Read(buffer []byte) (int, error) {
	read, readError := reader.source.Read(buffer)
	reader.count.Add(int64(read))
	return read, readError
}

func (reader *countingReader) Close() error { return reader.source.Close() }
