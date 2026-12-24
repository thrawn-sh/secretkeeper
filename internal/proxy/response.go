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

var errorUnsupportedEncoding = errors.New("unsupported content encoding")

// modifyResponse rewrites redirect headers into proxy form and masks
// secret values in headers and text bodies.
func (server *Server) modifyResponse(response *http.Response, state *configurationState, runtime *ruleRuntime, rule *config.Rule, details *requestDetails) error {
	// ReverseProxy clears the response headers after forwarding a 1xx
	// response, so the request id is set again here.
	response.Header.Set(RequestIDHeader, details.requestID)
	for _, headerName := range []string{"Location", "Content-Location"} {
		if value := response.Header.Get(headerName); value != "" {
			response.Header.Set(headerName, server.rewriteURL(value, state, runtime, rule, details))
		}
	}
	if links := response.Header.Values("Link"); len(links) > 0 {
		response.Header.Del("Link")
		for _, link := range links {
			response.Header.Add("Link", rewriteLinks(link, func(linkURL string) string {
				return server.rewriteURL(linkURL, state, runtime, rule, details)
			}))
		}
	}

	if runtime.redaction.Empty() {
		return nil
	}
	server.redactHeaders(response.Header, runtime.redaction, details)
	if response.StatusCode == http.StatusSwitchingProtocols {
		return nil // the body is the upgraded connection; frames are not masked
	}
	// Trailers arrive after the body; the transport fills (or creates)
	// response.Trailer at the end of the body, so they are masked there,
	// for every content type.
	response.Body = &trailerRedactingBody{source: response.Body, finish: func() {
		server.redactHeaders(response.Trailer, runtime.redaction, details)
	}}

	if response.StatusCode == http.StatusNoContent ||
		response.StatusCode == http.StatusNotModified || details.method == http.MethodHead || !textual(response.Header.Get("Content-Type")) {
		return nil
	}
	body := response.Body
	contentEncodings := response.Header.Values("Content-Encoding")
	if len(contentEncodings) > 1 || len(contentEncodings) == 1 && strings.Contains(contentEncodings[0], ",") {
		return errorUnsupportedEncoding // stacked encodings are not unpacked
	}
	switch strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip", "x-gzip":
		gzipReader, gzipError := gzip.NewReader(response.Body)
		if gzipError != nil {
			return errorUnsupportedEncoding
		}
		body = &gzipBody{Reader: gzipReader, source: response.Body}
		response.Header.Del("Content-Encoding")
	default:
		return errorUnsupportedEncoding
	}
	response.Body = redact.NewReader(body, runtime.redaction, func(counts redact.Counts) { server.reportRedacted(details, "body", counts) })
	response.Header.Del("Content-Length")
	response.Header.Del("Content-Md5")
	response.Header.Del("Digest")
	response.ContentLength = -1
	return nil
}

// trailerRedactingBody calls finish once, at the end of the body or on
// Close, whichever comes first.
type trailerRedactingBody struct {
	source   io.ReadCloser
	finish   func()
	finished bool
}

func (body *trailerRedactingBody) Read(data []byte) (int, error) {
	count, readError := body.source.Read(data)
	if errors.Is(readError, io.EOF) {
		body.finishOnce()
	}
	return count, readError
}

func (body *trailerRedactingBody) Close() error {
	closeError := body.source.Close()
	body.finishOnce()
	return closeError
}

func (body *trailerRedactingBody) finishOnce() {
	if !body.finished {
		body.finished = true
		body.finish()
	}
}

type gzipBody struct {
	*gzip.Reader
	source io.Closer
}

func (body *gzipBody) Close() error {
	_ = body.Reader.Close()
	return body.source.Close()
}

// textual reports whether a content type is scanned. A missing or
// unparsable type is scanned (safe default).
func textual(contentType string) bool {
	if strings.TrimSpace(contentType) == "" {
		return true
	}
	mediaType, _, parseError := mime.ParseMediaType(contentType)
	if parseError != nil {
		return true
	}
	switch {
	case strings.HasPrefix(mediaType, "text/"):
		return true
	case mediaType == "application/json", mediaType == "application/xml", mediaType == "application/x-www-form-urlencoded",
		mediaType == "application/javascript", mediaType == "application/x-ndjson", mediaType == "application/graphql-response+json":
		return true
	case strings.HasPrefix(mediaType, "application/") && (strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")):
		return true
	}
	return false
}

// redactHeaders drops headers whose name contains a secret and masks
// values.
func (server *Server) redactHeaders(header http.Header, set *redact.Set, details *requestDetails) {
	var names []string
	for name := range header {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if counts := set.ContainsFold(name); counts != nil {
			header.Del(name)
			server.reportRedacted(details, "header_name", counts)
			continue
		}
		values := header[name]
		for index, value := range values {
			if replaced, counts := set.ReplaceString(value); counts != nil {
				values[index] = replaced
				server.reportRedacted(details, name, counts)
			}
		}
	}
}

func (server *Server) reportRedacted(details *requestDetails, location string, counts redact.Counts) {
	if counts.Total() == 0 {
		return
	}
	for _, name := range counts.Names() {
		server.metrics.Add("secretkeeper_redacted_total", float64(counts[name]), "secret", name)
		_ = server.logger.Log(logging.Security, slog.LevelWarn, "security.secret_redacted", "secret value masked in response",
			append(details.attributes(), slog.String("secret", name), slog.String("location", location), slog.Int("count", counts[name]))...)
	}
}

// rewriteURL turns an upstream URL into proxy form when one of the agent's
// rules reaches its target, and removes injected query parameters.
func (server *Server) rewriteURL(raw string, state *configurationState, runtime *ruleRuntime, rule *config.Rule, details *requestDetails) string {
	parsed, parseError := url.Parse(raw)
	if parseError != nil {
		return raw
	}
	strip := func(toStrip *url.URL) {
		if len(runtime.injectedQuery) > 0 && toStrip.RawQuery != "" {
			toStrip.RawQuery = removeQuery(toStrip.RawQuery, runtime.injectedQuery)
		}
	}
	if !rule.RewriteResponses {
		strip(parsed)
		return parsed.String()
	}
	scheme, host, port := details.requestTarget.Scheme, details.requestTarget.Host, details.requestTarget.Port
	switch {
	case parsed.Scheme == "" && parsed.Host == "" && strings.HasPrefix(parsed.Path, "/"):
		// absolute path on the same target
	case parsed.Host != "":
		linkScheme := parsed.Scheme
		if linkScheme == "" {
			linkScheme = details.requestTarget.Scheme
		}
		switch linkScheme {
		case "https", "http", "wss", "ws":
		default:
			strip(parsed)
			return parsed.String()
		}
		rawHost := parsed.Hostname()
		if strings.Contains(rawHost, ":") {
			rawHost = "[" + rawHost + "]"
		}
		normalizedHost, normalizeError := hostmatch.Normalize(rawHost)
		if normalizeError != nil || parsed.User != nil {
			strip(parsed)
			return parsed.String()
		}
		linkPort := 443
		if linkScheme == "http" || linkScheme == "ws" {
			linkPort = 80
		}
		if parsed.Port() != "" {
			var portError error
			if linkPort, portError = strconv.Atoi(parsed.Port()); portError != nil {
				strip(parsed)
				return parsed.String()
			}
		}
		if !state.configuration.AgentReaches(details.agent, linkScheme, normalizedHost, linkPort) {
			strip(parsed)
			return parsed.String()
		}
		scheme, host, port = linkScheme, normalizedHost, linkPort
	default:
		strip(parsed) // relative path: resolves correctly against the proxy URL
		return parsed.String()
	}
	strip(parsed)
	rewritten := target.Base(scheme, host, port) + parsed.EscapedPath()
	if parsed.RawQuery != "" {
		rewritten += "?" + parsed.RawQuery
	}
	if parsed.Fragment != "" {
		rewritten += "#" + parsed.EscapedFragment()
	}
	return rewritten
}

// rewriteLinks rewrites every <url> in a Link header value.
func rewriteLinks(value string, rewrite func(string) string) string {
	var builder strings.Builder
	for {
		start := strings.IndexByte(value, '<')
		if start < 0 {
			break
		}
		length := strings.IndexByte(value[start:], '>')
		if length < 0 {
			break
		}
		builder.WriteString(value[:start+1])
		builder.WriteString(rewrite(value[start+1 : start+length]))
		builder.WriteByte('>')
		value = value[start+length+1:]
	}
	builder.WriteString(value)
	return builder.String()
}

// upstreamError reduces an upstream error to a type and code; its Error()
// text is never logged (it may contain URLs with injected secrets).
func (server *Server) upstreamError(responseWriter http.ResponseWriter, details *requestDetails, failure error) {
	var ssrfError *SSRFError
	if errors.As(failure, &ssrfError) {
		server.deny(responseWriter, details, http.StatusForbidden, "security.ssrf_blocked", "ssrf_blocked", "target resolves to an address that is not allowed")
		return
	}
	status, event, reason := http.StatusBadGateway, "upstream.failed", "connect_failed"
	var networkError net.Error
	var certificateVerificationError *tls.CertificateVerificationError
	var alert tls.AlertError
	var recordHeaderError tls.RecordHeaderError
	var unknownAuthorityError x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var invalidCertificateError x509.CertificateInvalidError
	var dnsError *net.DNSError
	switch {
	case errors.Is(failure, context.Canceled):
		status, event, reason = 499, "upstream.canceled", "client_canceled"
	case errors.Is(failure, errorUnsupportedEncoding):
		event, reason = "upstream.bad_response", "unsupported_encoding"
	case errors.As(failure, &certificateVerificationError), errors.As(failure, &unknownAuthorityError),
		errors.As(failure, &hostnameError), errors.As(failure, &invalidCertificateError):
		event, reason = "upstream.tls_failed", "certificate"
	case errors.As(failure, &alert):
		event, reason = "upstream.tls_failed", "alert_"+strings.ReplaceAll(alert.Error(), " ", "_")
	case errors.As(failure, &recordHeaderError):
		event, reason = "upstream.tls_failed", "not_tls"
	case errors.As(failure, &dnsError):
		reason = "dns"
		if dnsError.IsNotFound {
			reason = "dns_not_found"
		}
	case errors.As(failure, &networkError) && networkError.Timeout():
		status, event, reason = http.StatusGatewayTimeout, "upstream.timeout", "timeout"
	}
	_ = server.logger.Log(logging.Upstream, slog.LevelWarn, event, "upstream request failed", append(details.attributes(), slog.String("reason", reason))...)
	if status == 499 {
		details.responseRecorder.status = 499 // nothing is sent, the client is gone
		return
	}
	writeErrorResponse(responseWriter, status, reason, publicMessage(status))
}
