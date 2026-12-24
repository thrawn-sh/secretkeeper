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
	log     *logging.Logger
	metrics *metrics.Registry
	opts    Options
	own     []netip.Addr
	state   atomic.Pointer[state]
}

type state struct {
	cfg    *config.Config
	rules  map[*config.Rule]*ruleState // lookup only
	egress *net.Dialer
}

type ruleState struct {
	transport *http.Transport
	redact    *redact.Set
	query     []string // injected query parameters
}

// New returns a Server.
func New(l *logging.Logger, m *metrics.Registry, opts Options) *Server {
	return &Server{log: l, metrics: m, opts: opts, own: ownAddrs()}
}

// Apply switches to a new configuration atomically. Requests in flight
// finish with the old one; its idle connections are closed.
func (s *Server) Apply(cfg *config.Config) {
	st := &state{cfg: cfg, rules: map[*config.Rule]*ruleState{}, egress: newDialer(s.opts.EgressPrivateCIDRs, s.own)}
	for _, r := range cfg.Rules {
		st.rules[r] = &ruleState{
			transport: newTransport(r, s.own, s.opts.RootCAs),
			redact:    redactSet(r),
			query:     injectedQuery(r),
		}
	}
	old := s.state.Swap(st)
	s.log.SetSecrets(redact.NewSet(cfg.Secrets))
	if old != nil {
		for _, rs := range old.rules {
			rs.transport.CloseIdleConnections()
		}
	}
}

// Ready reports whether a configuration is active.
func (s *Server) Ready() bool { return s.state.Load() != nil }

// reqInfo collects what the access line reports.
type reqInfo struct {
	id      string
	start   time.Time
	agent   string
	rule    string
	method  string
	tg      target.Target
	logPath string
	upMS    int64
	bytesIn *countingReader
	rec     *recorder
	denied  bool
}

func (i *reqInfo) attrs() []slog.Attr {
	a := []slog.Attr{slog.String("request_id", i.id), slog.String("method", i.method)}
	if i.agent != "" {
		a = append(a, slog.String("agent", i.agent))
	}
	if i.rule != "" {
		a = append(a, slog.String("rule", i.rule))
	}
	if i.tg.Host != "" {
		a = append(a, slog.String("scheme", i.tg.Scheme), slog.String("host", i.tg.Host), slog.Int("port", i.tg.Port))
		path := i.tg.Path
		if i.logPath != "" {
			path = i.logPath
		}
		if path != "" {
			a = append(a, slog.String("path", path))
		}
		if keys := target.QueryKeys(i.tg.RawQuery); len(keys) > 0 {
			a = append(a, slog.Any("query_keys", keys))
		}
	}
	return a
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info := &reqInfo{id: logging.NewRequestID(), start: time.Now(), method: r.Method}
	info.rec = &recorder{ResponseWriter: w}
	info.bytesIn = &countingReader{r: r.Body}
	r.Body = info.bytesIn
	w = info.rec
	w.Header().Set(RequestIDHeader, info.id)

	st := s.state.Load()
	if st == nil {
		writeError(w, http.StatusServiceUnavailable, "not_ready", "proxy not ready")
		return
	}
	if !s.log.Healthy() {
		// Fail-closed: without a working audit log nothing is forwarded.
		// The probe line tells whether the log works again.
		if err := s.log.Log(logging.Security, slog.LevelWarn, "security.log_recovered", "log writable again after a write error", info.attrs()...); err != nil {
			writeError(w, http.StatusServiceUnavailable, "log_unavailable", "proxy cannot log, request refused")
			return
		}
	}

	// Agent identity.
	id := auth.Identify(r.Header, st.cfg.Agents)
	switch {
	case !id.Found:
		s.deny(w, info, http.StatusProxyAuthRequired, "security.auth_missing", "auth_missing", "no agent token")
		return
	case id.Agent == nil:
		s.deny(w, info, http.StatusProxyAuthRequired, "security.auth_invalid", "auth_invalid", "unknown agent token")
		return
	}
	info.agent = id.Agent.Name
	if addr, err := netip.ParseAddrPort(r.RemoteAddr); err != nil || !id.Agent.AllowsSource(addr.Addr()) {
		s.deny(w, info, http.StatusProxyAuthRequired, "security.source_mismatch", "source_mismatch", "token used from a source address that is not allowed")
		return
	}

	if r.Method == http.MethodConnect {
		s.serveConnect(w, r, st, info)
		return
	}

	tg, err := target.Parse(r.RequestURI)
	if err != nil {
		var te *target.Error
		reason := "bad_target"
		if errors.As(err, &te) {
			reason = te.Reason
		}
		s.deny(w, info, http.StatusBadRequest, "security.bad_target", reason, "request target not in proxy form or not normalized")
		return
	}
	info.tg = tg

	m, why := st.cfg.Match(config.Request{Agent: info.agent, Method: r.Method, Target: tg})
	if m == nil {
		detail := "no rule allows this request"
		if why == config.DenyConflict {
			detail = "two rules match equally"
		}
		s.deny(w, info, http.StatusForbidden, "security.no_rule", why, detail)
		return
	}
	info.rule = m.Rule.ID
	if m.Rule.LogPathPrefix {
		info.logPath = m.Prefix
	}
	if m.Rule.UsesSecret() && !tg.Secure() {
		s.deny(w, info, http.StatusForbidden, "security.plain_with_secret", "plain_with_secret", "secrets are only sent over TLS")
		return
	}

	if m.GitOp == gitproto.ReceivePack {
		if !s.checkPush(w, r, m, info) {
			return
		}
	}

	s.forward(w, r, st, st.rules[m.Rule], m.Rule, info, id.Header)
}

// checkPush reads the ref updates of a push and rejects refs the rule
// does not allow. The body is restored for forwarding.
func (s *Server) checkPush(w http.ResponseWriter, r *http.Request, m *config.Match, info *reqInfo) bool {
	if ce := r.Header.Get("Content-Encoding"); ce != "" && ce != "identity" {
		s.deny(w, info, http.StatusForbidden, "security.git_ref_denied", "push_encoded", "compressed push requests cannot be checked")
		return false
	}
	updates, consumed, err := gitproto.ReadCommands(r.Body)
	if err != nil {
		s.deny(w, info, http.StatusForbidden, "security.git_ref_denied", "push_unreadable", "push commands could not be read")
		return false
	}
	for _, u := range updates {
		if !m.Rule.Git.AllowsRef(u.Ref) {
			s.deny(w, info, http.StatusForbidden, "security.git_ref_denied", "ref_not_allowed", "push to a ref that is not allowed", slog.String("ref", u.Ref))
			return false
		}
	}
	r.Body = &joinedBody{Reader: io.MultiReader(bytes.NewReader(consumed), r.Body), closer: r.Body}
	return true
}

type joinedBody struct {
	io.Reader
	closer io.Closer
}

func (j *joinedBody) Close() error { return j.closer.Close() }

// deny logs a security line and an access line (unless suppressed) and
// answers with a generic JSON error.
func (s *Server) deny(w http.ResponseWriter, info *reqInfo, status int, event, reason, detail string, extra ...slog.Attr) {
	info.denied = true
	s.metrics.Increment("secretkeeper_denied_total", "reason", reason)
	key := info.agent + "|" + info.tg.Authority() + "|" + reason
	if s.log.AllowDenial(key, slog.String("agent", info.agent), slog.String("reason", reason)) {
		attrs := append(info.attrs(), slog.String("reason", reason), slog.String("detail", detail))
		attrs = append(attrs, extra...)
		err := s.log.Log(logging.Security, slog.LevelWarn, event, detail, attrs...)
		if err != nil {
			status, reason = http.StatusServiceUnavailable, "log_unavailable"
		}
		defer func() {
			_ = s.log.Log(logging.Access, slog.LevelInfo, "access.denied", "request denied", append(info.attrs(),
				slog.Int("status", status), slog.String("reason", reason), slog.Int64("duration_ms", time.Since(info.start).Milliseconds()))...)
		}()
	}
	if status == http.StatusProxyAuthRequired {
		w.Header().Set("Proxy-Authenticate", `Basic realm="secretkeeper"`)
	}
	writeError(w, status, reason, publicMessage(status))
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

func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// forward sends the request upstream through the rule's transport.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, st *state, rs *ruleState, rule *config.Rule, info *reqInfo, tokenHeader string) {
	tg := info.tg
	s.metrics.Streams.Add(1)
	defer s.metrics.Streams.Add(-1)
	var upStart time.Time

	defer func() {
		p := recover()
		status := info.rec.status
		if p != nil {
			status = 0 // aborted mid-stream
		}
		if info.denied { // logged by deny (SSRF found while dialing)
			if p != nil {
				panic(p)
			}
			return
		}
		s.metrics.Increment("secretkeeper_requests_total", "agent", info.agent, "rule", info.rule, "status", strconv.Itoa(status))
		_ = s.log.Log(logging.Access, slog.LevelInfo, "access.forwarded", "request forwarded", append(info.attrs(),
			slog.Int("status", status),
			slog.Int64("bytes_in", info.bytesIn.n),
			slog.Int64("bytes_out", info.rec.bytes),
			slog.Int64("duration_ms", time.Since(info.start).Milliseconds()),
			slog.Int64("upstream_ms", info.upMS),
		)...)
		if p != nil {
			panic(p)
		}
	}()

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL = &url.URL{Scheme: tg.HTTPScheme(), Host: tg.Authority(), Path: tg.Path, RawPath: tg.RawPath, RawQuery: tg.RawQuery}
			out.Host = tg.HostHeader()
			for name := range out.Header {
				if len(name) > 6 && http.CanonicalHeaderKey(name[:6]) == "Proxy-" {
					out.Header.Del(name)
				}
			}
			out.Header.Del(tokenHeader)
			auth.StripTokens(out.Header)
			inject(out, rule)
			if rule.UsesSecret() {
				out.Header.Set("Accept-Encoding", "identity")
			}
			upStart = time.Now()
		},
		Transport:     rs.transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0), // its messages may contain URLs with secrets
		ModifyResponse: func(res *http.Response) error {
			info.upMS = time.Since(upStart).Milliseconds()
			return s.modifyResponse(res, st, rs, rule, info)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if !upStart.IsZero() {
				info.upMS = time.Since(upStart).Milliseconds()
			}
			s.upstreamError(w, info, err)
		},
	}
	rp.ServeHTTP(w, r)
}

// recorder records the status and body size of the response.
type recorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type countingReader struct {
	r io.ReadCloser
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) Close() error { return c.r.Close() }
