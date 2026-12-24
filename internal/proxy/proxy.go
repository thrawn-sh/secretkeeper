// SPDX-License-Identifier: AGPL-3.0-or-later

// Package proxy is the secretkeeper HTTP handler: it authenticates the agent,
// matches the request against the rules, injects secrets, forwards the
// request and cleans up the response.
package proxy

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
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

// RequestIDHeader carries the request id back to the agent (never
// upstream).
const RequestIDHeader = "X-Secretkeeper-Request-Id"

// Options for a Server.
type Options struct {
	// RootCAs replaces the system roots for rules without ca_file (tests).
	RootCAs *x509.CertPool
	// EgressPrivateCIDRs allows private CONNECT targets (tests only).
	EgressPrivateCIDRs []netip.Prefix
}

// Server is the proxy handler. Apply a configuration before serving.
type Server struct {
	logger       *logging.Logger
	metrics      *metrics.Registry
	options      Options
	ownAddresses []netip.Addr
	current      atomic.Pointer[configurationState]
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
}

// New returns a Server.
func New(logger *logging.Logger, registry *metrics.Registry, options Options) *Server {
	return &Server{logger: logger, metrics: registry, options: options, ownAddresses: ownAddresses()}
}

// Apply switches to a new configuration atomically. Requests in flight
// finish with the old one; its idle connections are closed.
func (server *Server) Apply(configuration *config.Config) {
	state := &configurationState{
		configuration: configuration,
		rules:         map[*config.Rule]*ruleRuntime{},
		egress:        newDialer(server.options.EgressPrivateCIDRs, server.ownAddresses),
	}
	for _, rule := range configuration.Rules {
		state.rules[rule] = &ruleRuntime{
			transport:     newTransport(rule, server.ownAddresses, server.options.RootCAs),
			redaction:     redactSet(rule),
			injectedQuery: injectedQuery(rule),
		}
	}
	previous := server.current.Swap(state)
	server.logger.SetSecrets(redact.NewSet(configuration.Secrets))
	if previous != nil {
		for _, runtime := range previous.rules {
			runtime.transport.CloseIdleConnections()
		}
	}
}

// Ready reports whether a configuration is active.
func (server *Server) Ready() bool { return server.current.Load() != nil }

// requestInfo collects what the access line reports.
type requestInfo struct {
	id                   string
	start                time.Time
	agent                string
	rule                 string
	method               string
	requestTarget        target.Target
	logPath              string
	upstreamMilliseconds int64
	requestBody          *countingReader
	responseRecorder     *recorder
	denied               bool
}

func (info *requestInfo) attributes() []slog.Attr {
	attributes := []slog.Attr{slog.String("request_id", info.id), slog.String("method", info.method)}
	if info.agent != "" {
		attributes = append(attributes, slog.String("agent", info.agent))
	}
	if info.rule != "" {
		attributes = append(attributes, slog.String("rule", info.rule))
	}
	if info.requestTarget.Host != "" {
		attributes = append(attributes, slog.String("scheme", info.requestTarget.Scheme),
			slog.String("host", info.requestTarget.Host), slog.Int("port", info.requestTarget.Port))
		path := info.requestTarget.Path
		if info.logPath != "" {
			path = info.logPath
		}
		if path != "" {
			attributes = append(attributes, slog.String("path", path))
		}
		if keys := target.QueryKeys(info.requestTarget.RawQuery); len(keys) > 0 {
			attributes = append(attributes, slog.Any("query_keys", keys))
		}
	}
	return attributes
}

// ServeHTTP implements http.Handler.
func (server *Server) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	info := &requestInfo{id: logging.NewRequestID(), start: time.Now(), method: request.Method}
	info.responseRecorder = &recorder{ResponseWriter: responseWriter}
	info.requestBody = &countingReader{source: request.Body}
	request.Body = info.requestBody
	responseWriter = info.responseRecorder
	responseWriter.Header().Set(RequestIDHeader, info.id)

	state := server.current.Load()
	if state == nil {
		writeErrorResponse(responseWriter, http.StatusServiceUnavailable, "not_ready", "proxy not ready")
		return
	}
	if !server.logger.Healthy() {
		// Fail-closed: without a working audit log nothing is forwarded.
		// The probe line tells whether the log works again.
		if logError := server.logger.Log(logging.Security, slog.LevelWarn, "security.log_recovered", "log writable again after a write error", info.attributes()...); logError != nil {
			writeErrorResponse(responseWriter, http.StatusServiceUnavailable, "log_unavailable", "proxy cannot log, request refused")
			return
		}
	}

	// Agent identity.
	identity := auth.Identify(request.Header, state.configuration.Agents)
	switch {
	case !identity.Found:
		server.deny(responseWriter, info, http.StatusProxyAuthRequired, "security.auth_missing", "auth_missing", "no agent token")
		return
	case identity.Agent == nil:
		server.deny(responseWriter, info, http.StatusProxyAuthRequired, "security.auth_invalid", "auth_invalid", "unknown agent token")
		return
	}
	info.agent = identity.Agent.Name
	if remote, parseError := netip.ParseAddrPort(request.RemoteAddr); parseError != nil || !identity.Agent.AllowsSource(remote.Addr()) {
		server.deny(responseWriter, info, http.StatusProxyAuthRequired, "security.source_mismatch", "source_mismatch", "token used from a source address that is not allowed")
		return
	}

	if request.Method == http.MethodConnect {
		server.serveConnect(responseWriter, request, state, info)
		return
	}

	requestTarget, parseError := target.Parse(request.RequestURI)
	if parseError != nil {
		var targetError *target.Error
		reason := "bad_target"
		if errors.As(parseError, &targetError) {
			reason = targetError.Reason
		}
		server.deny(responseWriter, info, http.StatusBadRequest, "security.bad_target", reason, "request target not in proxy form or not normalized")
		return
	}
	info.requestTarget = requestTarget

	match, denyReason := state.configuration.Match(config.Request{Agent: info.agent, Method: request.Method, Target: requestTarget})
	if match == nil {
		detail := "no rule allows this request"
		if denyReason == config.DenyConflict {
			detail = "two rules match equally"
		}
		server.deny(responseWriter, info, http.StatusForbidden, "security.no_rule", denyReason, detail)
		return
	}
	info.rule = match.Rule.ID
	if match.Rule.LogPathPrefix {
		info.logPath = match.Prefix
	}
	if match.Rule.UsesSecret() && !requestTarget.Secure() {
		server.deny(responseWriter, info, http.StatusForbidden, "security.plain_with_secret", "plain_with_secret", "secrets are only sent over TLS")
		return
	}

	if match.GitOp == gitproto.ReceivePack {
		if !server.checkPush(responseWriter, request, match, info) {
			return
		}
	}

	server.forward(responseWriter, request, state, state.rules[match.Rule], match.Rule, info, identity.Header)
}

// checkPush reads the ref updates of a push and rejects refs the rule
// does not allow. The body is restored for forwarding.
func (server *Server) checkPush(responseWriter http.ResponseWriter, request *http.Request, match *config.Match, info *requestInfo) bool {
	if contentEncoding := request.Header.Get("Content-Encoding"); contentEncoding != "" && contentEncoding != "identity" {
		server.deny(responseWriter, info, http.StatusForbidden, "security.git_ref_denied", "push_encoded", "compressed push requests cannot be checked")
		return false
	}
	updates, consumed, readError := gitproto.ReadCommands(request.Body)
	if readError != nil {
		server.deny(responseWriter, info, http.StatusForbidden, "security.git_ref_denied", "push_unreadable", "push commands could not be read")
		return false
	}
	for _, update := range updates {
		if !match.Rule.Git.AllowsRef(update.Ref) {
			server.deny(responseWriter, info, http.StatusForbidden, "security.git_ref_denied", "ref_not_allowed", "push to a ref that is not allowed", slog.String("ref", update.Ref))
			return false
		}
	}
	request.Body = &joinedBody{Reader: io.MultiReader(bytes.NewReader(consumed), request.Body), closer: request.Body}
	return true
}

type joinedBody struct {
	io.Reader
	closer io.Closer
}

func (body *joinedBody) Close() error { return body.closer.Close() }

// deny logs a security line and an access line (unless suppressed) and
// answers with a generic JSON error.
func (server *Server) deny(responseWriter http.ResponseWriter, info *requestInfo, status int, event, reason, detail string, extra ...slog.Attr) {
	info.denied = true
	server.metrics.Increment("secretkeeper_denied_total", "reason", reason)
	key := info.agent + "|" + info.requestTarget.Authority() + "|" + reason
	if server.logger.AllowDenial(key, slog.String("agent", info.agent), slog.String("reason", reason)) {
		attributes := append(info.attributes(), slog.String("reason", reason), slog.String("detail", detail))
		attributes = append(attributes, extra...)
		logError := server.logger.Log(logging.Security, slog.LevelWarn, event, detail, attributes...)
		if logError != nil {
			status, reason = http.StatusServiceUnavailable, "log_unavailable"
		}
		defer func() {
			_ = server.logger.Log(logging.Access, slog.LevelInfo, "access.denied", "request denied", append(info.attributes(),
				slog.Int("status", status), slog.String("reason", reason), slog.Int64("duration_ms", time.Since(info.start).Milliseconds()))...)
		}()
	}
	if status == http.StatusProxyAuthRequired {
		responseWriter.Header().Set("Proxy-Authenticate", `Basic realm="secretkeeper"`)
	}
	writeErrorResponse(responseWriter, status, reason, publicMessage(status))
}

func publicMessage(status int) string {
	switch status {
	case http.StatusProxyAuthRequired:
		return "agent authentication required"
	case http.StatusBadRequest:
		return "invalid proxy request target"
	case http.StatusForbidden:
		return "request not allowed by secretkeeper policy"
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
func (server *Server) forward(responseWriter http.ResponseWriter, request *http.Request, state *configurationState, runtime *ruleRuntime, rule *config.Rule, info *requestInfo, tokenHeader string) {
	requestTarget := info.requestTarget
	server.metrics.Streams.Add(1)
	defer server.metrics.Streams.Add(-1)
	var upstreamStart time.Time

	defer func() {
		panicValue := recover()
		status := info.responseRecorder.status
		if panicValue != nil {
			status = 0 // aborted mid-stream
		}
		if info.denied { // logged by deny (SSRF found while dialing)
			if panicValue != nil {
				panic(panicValue)
			}
			return
		}
		server.metrics.Increment("secretkeeper_requests_total", "agent", info.agent, "rule", info.rule, "status", strconv.Itoa(status))
		_ = server.logger.Log(logging.Access, slog.LevelInfo, "access.forwarded", "request forwarded", append(info.attributes(),
			slog.Int("status", status),
			slog.Int64("bytes_in", info.requestBody.count),
			slog.Int64("bytes_out", info.responseRecorder.bytes),
			slog.Int64("duration_ms", time.Since(info.start).Milliseconds()),
			slog.Int64("upstream_ms", info.upstreamMilliseconds),
		)...)
		if panicValue != nil {
			panic(panicValue)
		}
	}()

	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			outgoing := proxyRequest.Out
			outgoing.URL = &url.URL{
				Scheme:   requestTarget.HTTPScheme(),
				Host:     requestTarget.Authority(),
				Path:     requestTarget.Path,
				RawPath:  requestTarget.RawPath,
				RawQuery: requestTarget.RawQuery,
			}
			outgoing.Host = requestTarget.HostHeader()
			for name := range outgoing.Header {
				if len(name) > 6 && http.CanonicalHeaderKey(name[:6]) == "Proxy-" {
					outgoing.Header.Del(name)
				}
			}
			outgoing.Header.Del(tokenHeader)
			auth.StripTokens(outgoing.Header)
			inject(outgoing, rule)
			if rule.UsesSecret() {
				outgoing.Header.Set("Accept-Encoding", "identity")
			}
			upstreamStart = time.Now()
		},
		Transport:     runtime.transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0), // its messages may contain URLs with secrets
		ModifyResponse: func(response *http.Response) error {
			info.upstreamMilliseconds = time.Since(upstreamStart).Milliseconds()
			return server.modifyResponse(response, state, runtime, rule, info)
		},
		ErrorHandler: func(errorResponseWriter http.ResponseWriter, _ *http.Request, upstreamFailure error) {
			if !upstreamStart.IsZero() {
				info.upstreamMilliseconds = time.Since(upstreamStart).Milliseconds()
			}
			server.upstreamError(errorResponseWriter, info, upstreamFailure)
		},
	}
	reverseProxy.ServeHTTP(responseWriter, request)
}

// recorder records the status and body size of the response.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (responseRecorder *recorder) WriteHeader(statusCode int) {
	if responseRecorder.status == 0 && (statusCode >= 200 || statusCode == http.StatusSwitchingProtocols) {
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

type countingReader struct {
	source io.ReadCloser
	count  int64
}

func (reader *countingReader) Read(buffer []byte) (int, error) {
	read, readError := reader.source.Read(buffer)
	reader.count += int64(read)
	return read, readError
}

func (reader *countingReader) Close() error { return reader.source.Close() }
