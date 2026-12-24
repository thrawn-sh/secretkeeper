// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

var errEncoding = errors.New("unsupported content encoding")

// modifyResponse rewrites redirect headers into proxy form and masks
// secret values in headers and text bodies.
func (s *Server) modifyResponse(res *http.Response, st *state, rs *ruleState, rule *config.Rule, info *reqInfo) error {
	for _, h := range []string{"Location", "Content-Location"} {
		if v := res.Header.Get(h); v != "" {
			res.Header.Set(h, s.rewriteURL(v, st, rs, rule, info))
		}
	}
	if links := res.Header.Values("Link"); len(links) > 0 {
		res.Header.Del("Link")
		for _, l := range links {
			res.Header.Add("Link", rewriteLinks(l, func(u string) string { return s.rewriteURL(u, st, rs, rule, info) }))
		}
	}

	if rs.redact.Empty() {
		return nil
	}
	s.redactHeaders(res.Header, rs.redact, info)

	if res.StatusCode == http.StatusSwitchingProtocols || res.StatusCode == http.StatusNoContent ||
		res.StatusCode == http.StatusNotModified || info.method == http.MethodHead || !textual(res.Header.Get("Content-Type")) {
		return nil
	}
	body := res.Body
	switch strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(res.Body)
		if err != nil {
			return errEncoding
		}
		body = &gzipBody{Reader: zr, src: res.Body}
		res.Header.Del("Content-Encoding")
	default:
		return errEncoding
	}
	res.Body = redact.NewReader(body, rs.redact, func(c redact.Counts) { s.reportRedacted(info, "body", c) })
	res.Header.Del("Content-Length")
	res.Header.Del("Content-Md5")
	res.Header.Del("Digest")
	res.ContentLength = -1
	res.Trailer = nil // trailers would bypass the masking
	return nil
}

type gzipBody struct {
	*gzip.Reader
	src io.Closer
}

func (g *gzipBody) Close() error {
	_ = g.Reader.Close()
	return g.src.Close()
}

// textual reports whether a content type is scanned. A missing or
// unparsable type is scanned (safe default).
func textual(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return true
	}
	switch {
	case strings.HasPrefix(mt, "text/"):
		return true
	case mt == "application/json", mt == "application/xml", mt == "application/x-www-form-urlencoded",
		mt == "application/javascript", mt == "application/x-ndjson", mt == "application/graphql-response+json":
		return true
	case strings.HasPrefix(mt, "application/") && (strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml")):
		return true
	}
	return false
}

// redactHeaders drops headers whose name contains a secret and masks
// values.
func (s *Server) redactHeaders(h http.Header, set *redact.Set, info *reqInfo) {
	var names []string
	for name := range h {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if c := set.ContainsFold(name); c != nil {
			h.Del(name)
			s.reportRedacted(info, "header_name", c)
			continue
		}
		vals := h[name]
		for i, v := range vals {
			if nv, c := set.ReplaceString(v); c != nil {
				vals[i] = nv
				s.reportRedacted(info, name, c)
			}
		}
	}
}

func (s *Server) reportRedacted(info *reqInfo, where string, c redact.Counts) {
	if c.Total() == 0 {
		return
	}
	for _, name := range c.Names() {
		s.metrics.Add("secretkeeper_redacted_total", float64(c[name]), "secret", name)
		_ = s.log.Log(logging.Security, slog.LevelWarn, "security.secret_redacted", "secret value masked in response",
			append(info.attrs(), slog.String("secret", name), slog.String("location", where), slog.Int("count", c[name]))...)
	}
}

// rewriteURL turns an upstream URL into proxy form when one of the agent's
// rules reaches its target, and removes injected query parameters.
func (s *Server) rewriteURL(raw string, st *state, rs *ruleState, rule *config.Rule, info *reqInfo) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	strip := func(u *url.URL) {
		if len(rs.query) > 0 && u.RawQuery != "" {
			u.RawQuery = removeQuery(u.RawQuery, rs.query)
		}
	}
	if !rule.RewriteResponses {
		strip(u)
		return u.String()
	}
	scheme, host, port := info.tg.Scheme, info.tg.Host, info.tg.Port
	switch {
	case u.Scheme == "" && u.Host == "" && strings.HasPrefix(u.Path, "/"):
		// absolute path on the same target
	case u.Host != "":
		sc := u.Scheme
		if sc == "" {
			sc = info.tg.Scheme
		}
		switch sc {
		case "https", "http", "wss", "ws":
		default:
			strip(u)
			return u.String()
		}
		h := u.Hostname()
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		nh, err := hostmatch.Normalize(h)
		if err != nil || u.User != nil {
			strip(u)
			return u.String()
		}
		p := 443
		if sc == "http" || sc == "ws" {
			p = 80
		}
		if u.Port() != "" {
			if p, err = strconv.Atoi(u.Port()); err != nil {
				strip(u)
				return u.String()
			}
		}
		if !st.cfg.AgentReaches(info.agent, sc, nh, p) {
			strip(u)
			return u.String()
		}
		scheme, host, port = sc, nh, p
	default:
		strip(u) // relative path: resolves correctly against the proxy URL
		return u.String()
	}
	strip(u)
	out := target.Base(scheme, host, port) + u.EscapedPath()
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		out += "#" + u.EscapedFragment()
	}
	return out
}

// rewriteLinks rewrites every <url> in a Link header value.
func rewriteLinks(v string, f func(string) string) string {
	var sb strings.Builder
	for {
		i := strings.IndexByte(v, '<')
		if i < 0 {
			break
		}
		j := strings.IndexByte(v[i:], '>')
		if j < 0 {
			break
		}
		sb.WriteString(v[:i+1])
		sb.WriteString(f(v[i+1 : i+j]))
		sb.WriteByte('>')
		v = v[i+j+1:]
	}
	sb.WriteString(v)
	return sb.String()
}

// upstreamError reduces an upstream error to a type and code; err.Error()
// is never logged (it may contain URLs with injected secrets).
func (s *Server) upstreamError(w http.ResponseWriter, info *reqInfo, err error) {
	var ssrf *SSRFError
	if errors.As(err, &ssrf) {
		s.deny(w, info, http.StatusForbidden, "security.ssrf_blocked", "ssrf_blocked", "target resolves to an address that is not allowed")
		return
	}
	status, event, reason := http.StatusBadGateway, "upstream.failed", "connect_failed"
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var alert tls.AlertError
	var recErr tls.RecordHeaderError
	var unknownCA x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		status, event, reason = 499, "upstream.canceled", "client_canceled"
	case errors.Is(err, errEncoding):
		event, reason = "upstream.bad_response", "unsupported_encoding"
	case errors.As(err, &certErr), errors.As(err, &unknownCA), errors.As(err, &hostErr), errors.As(err, &invalid):
		event, reason = "upstream.tls_failed", "certificate"
	case errors.As(err, &alert):
		event, reason = "upstream.tls_failed", "alert_"+strings.ReplaceAll(alert.Error(), " ", "_")
	case errors.As(err, &recErr):
		event, reason = "upstream.tls_failed", "not_tls"
	case errors.As(err, &dnsErr):
		reason = "dns"
		if dnsErr.IsNotFound {
			reason = "dns_not_found"
		}
	case errors.As(err, &netErr) && netErr.Timeout():
		status, event, reason = http.StatusGatewayTimeout, "upstream.timeout", "timeout"
	}
	_ = s.log.Log(logging.Upstream, slog.LevelWarn, event, "upstream request failed", append(info.attrs(), slog.String("reason", reason))...)
	if status == 499 {
		info.rec.status = 499 // nothing is sent, the client is gone
		return
	}
	writeError(w, status, reason, publicMessage(status))
}
