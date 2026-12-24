// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// serveConnect handles egress: a CONNECT tunnel without secrets. The
// proxy only sees host and port; TLS stays end to end.
func (server *Server) serveConnect(responseWriter http.ResponseWriter, request *http.Request, state *configurationState, details *requestDetails) {
	rawHost, portText, splitError := net.SplitHostPort(request.RequestURI)
	port, portError := strconv.Atoi(portText)
	if splitError != nil || portError != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		server.deny(responseWriter, details, http.StatusBadRequest, "security.egress_denied", "bad_port", "CONNECT target invalid")
		return
	}
	if net.ParseIP(rawHost) != nil && rawHost != "" && rawHost[0] != '[' && net.ParseIP(rawHost).To4() == nil {
		rawHost = "[" + rawHost + "]"
	}
	host, normalizeError := hostmatch.Normalize(rawHost)
	if normalizeError != nil {
		server.deny(responseWriter, details, http.StatusBadRequest, "security.egress_denied", "bad_host", "CONNECT target invalid")
		return
	}
	details.requestTarget = target.Target{Scheme: "connect", Host: host, Port: port}

	switch {
	case state.configuration.ServiceHost(host):
		server.deny(responseWriter, details, http.StatusForbidden, "security.egress_denied", "service_host", "host has a service rule; use the proxy URL form")
		return
	case !state.configuration.EgressAllowed(host, port):
		server.deny(responseWriter, details, http.StatusForbidden, "security.egress_denied", "not_allowed", "host not allowed for egress")
		return
	}

	dialContext, cancel := context.WithTimeout(request.Context(), dialTimeout)
	upstream, dialError := state.egress.DialContext(dialContext, "tcp", details.requestTarget.Authority())
	cancel()
	if dialError != nil {
		var ssrfError *SSRFError
		if errors.As(dialError, &ssrfError) {
			server.deny(responseWriter, details, http.StatusForbidden, "security.egress_denied", "private_target", "host resolves to an address that is not allowed")
			return
		}
		server.upstreamError(responseWriter, details, dialError)
		return
	}
	defer func() { _ = upstream.Close() }()

	connection, bufferedConnection, hijackError := http.NewResponseController(responseWriter).Hijack()
	if hijackError != nil {
		writeErrorResponse(responseWriter, http.StatusInternalServerError, "hijack_failed", "tunnel not possible")
		return
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Time{})
	if _, writeError := io.WriteString(connection, "HTTP/1.1 200 Connection established\r\n\r\n"); writeError != nil {
		return
	}
	var source io.Reader = connection
	if buffered := bufferedConnection.Reader.Buffered(); buffered > 0 {
		source = io.MultiReader(io.LimitReader(bufferedConnection.Reader, int64(buffered)), connection)
	}

	// The tunnel carries only TLS to the host the CONNECT named: the
	// ClientHello is read before a byte goes upstream. A refused tunnel
	// is closed; the 200 has already been sent.
	timeout := server.options.ClientHelloTimeout
	if timeout <= 0 {
		timeout = defaultClientHelloTimeout
	}
	_ = connection.SetReadDeadline(time.Now().Add(timeout))
	hello, consumed, readError := readClientHello(request.Context(), source)
	_ = connection.SetReadDeadline(time.Time{})
	if reason, detail := checkClientHello(hello, readError, host); reason != "" {
		attributes := []slog.Attr{}
		if hello != nil && hello.serverName != "" {
			attributes = append(attributes, slog.String("server_name", hello.serverName))
		}
		server.logDenial(details, http.StatusForbidden, "security.egress_denied", reason, detail, attributes...)
		return
	}
	if _, writeError := upstream.Write(consumed); writeError != nil {
		return
	}

	server.metrics.Tunnels.Add(1)
	defer server.metrics.Tunnels.Add(-1)

	var bytesIn, bytesOut int64
	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	go func() {
		defer waitGroup.Done()
		copied, _ := io.Copy(upstream, source)
		bytesIn = int64(len(consumed)) + copied
		closeWrite(upstream)
	}()
	go func() {
		defer waitGroup.Done()
		bytesOut, _ = io.Copy(connection, upstream)
		closeWrite(connection)
	}()
	waitGroup.Wait()

	server.metrics.Increment("secretkeeper_tunnels_total", "agent", details.agent)
	_ = server.logger.Log(logging.Access, slog.LevelInfo, "access.tunneled", "tunnel closed", append(details.attributes(),
		slog.Int("status", http.StatusOK),
		slog.Int64("bytes_in", bytesIn), slog.Int64("bytes_out", bytesOut),
		slog.Int64("duration_ms", time.Since(details.start).Milliseconds()))...)
}

func closeWrite(connection net.Conn) {
	if halfCloser, supported := connection.(interface{ CloseWrite() error }); supported {
		_ = halfCloser.CloseWrite()
		return
	}
	_ = connection.Close()
}
