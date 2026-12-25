// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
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
	case !state.configuration.EgressAllowed(details.agent, host, port):
		server.deny(responseWriter, details, http.StatusForbidden, "security.egress_denied", "not_allowed", "host not allowed for egress")
		return
	}

	// Every CONNECT that is not denied ends with one access line, also
	// when the dial or the hijack fails or the tunnel is cut.
	var bytesIn, bytesOut int64
	established := false
	defer func() {
		if details.denied {
			return
		}
		if established {
			server.metrics.Increment("secretkeeper_tunnels_total", "agent", details.agent)
		}
		_ = server.logger.Log(logging.Access, slog.LevelInfo, "access.tunneled", "tunnel closed", append(details.attributes(),
			slog.Int("status", details.responseRecorder.status),
			slog.Int64("bytes_in", bytesIn), slog.Int64("bytes_out", bytesOut),
			slog.Int64("duration_ms", time.Since(details.start).Milliseconds()))...)
	}()

	dialContext, cancel := context.WithTimeout(request.Context(), dialTimeout)
	dialAddress := details.requestTarget.Authority()
	if address, fixed := server.options.EgressHosts[host]; fixed {
		dialAddress = net.JoinHostPort(address.String(), strconv.Itoa(port)) // tests only; the SSRF check still applies
	}
	upstream, dialError := state.egress.DialContext(dialContext, "tcp", dialAddress)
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

	// Hijack the server's own writer, not the recorder: the tunnel needs
	// the plain connection (half-close, splice).
	connection, bufferedConnection, hijackError := http.NewResponseController(details.responseRecorder.ResponseWriter).Hijack()
	if hijackError != nil {
		writeErrorResponse(responseWriter, http.StatusInternalServerError, "hijack_failed", "tunnel not possible")
		return
	}
	defer func() { _ = connection.Close() }()
	if !server.connections.track(connection, upstream) {
		return // shutting down
	}
	defer server.connections.untrack(connection, upstream)
	details.responseRecorder.status = http.StatusOK
	// The listener may wrap the connection; copy on the plain one so the
	// kernel can splice and CloseWrite reaches the socket.
	plain := connection
	if wrapped, isWrapped := connection.(interface{ NetConn() net.Conn }); isWrapped {
		plain = wrapped.NetConn()
	}
	_ = plain.SetDeadline(time.Time{})
	if _, writeError := io.WriteString(plain, "HTTP/1.1 200 Connection established\r\n\r\n"); writeError != nil {
		return
	}
	var source io.Reader = plain
	if buffered := bufferedConnection.Reader.Buffered(); buffered > 0 {
		source = io.MultiReader(io.LimitReader(bufferedConnection.Reader, int64(buffered)), plain)
	}

	// The tunnel carries only TLS to the host the CONNECT named: the
	// ClientHello is read before a byte goes upstream. A refused tunnel
	// is closed; the 200 has already been sent.
	timeout := server.options.ClientHelloTimeout
	if timeout <= 0 {
		timeout = defaultClientHelloTimeout
	}
	_ = plain.SetReadDeadline(time.Now().Add(timeout))
	hello, consumed, readError := readClientHello(request.Context(), source)
	_ = plain.SetReadDeadline(time.Time{})
	if reason, detail := checkClientHello(hello, readError, host); reason != "" {
		attributes := []slog.Attr{}
		if hello != nil && hello.serverName != "" {
			attributes = append(attributes, slog.String("server_name", hello.serverName))
		}
		server.logDenial(details, http.StatusOK, "security.egress_denied", reason, detail, attributes...)
		return
	}
	// A tunnel can stay open for hours and its access line is written when
	// it closes. This line records it while it is open; without it, no
	// tunnel (fail-closed).
	if server.logger.Log(logging.Access, slog.LevelInfo, "access.tunnel_opened", "tunnel open", details.attributes()...) != nil {
		return
	}
	if _, writeError := upstream.Write(consumed); writeError != nil {
		return
	}
	bytesIn = int64(len(consumed))
	established = true

	server.metrics.Tunnels.Add(1)
	defer server.metrics.Tunnels.Add(-1)

	idleTimeout := server.options.TunnelIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultTunnelIdleTimeout
	}
	activity := &tunnelActivity{}
	activity.touch()
	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	go func() {
		defer waitGroup.Done()
		copied, copyError := copyWithIdleTimeout(upstream, source, plain, activity, idleTimeout)
		bytesIn += copied
		if copyError != nil {
			// A broken side ends both: the other copy would wait for
			// TCP keepalive otherwise.
			_ = plain.Close()
			_ = upstream.Close()
			return
		}
		closeWrite(upstream)
	}()
	go func() {
		defer waitGroup.Done()
		copied, copyError := copyWithIdleTimeout(plain, upstream, upstream, activity, idleTimeout)
		bytesOut = copied
		if copyError != nil {
			_ = plain.Close()
			_ = upstream.Close()
			return
		}
		closeWrite(plain)
	}()
	waitGroup.Wait()
}

// defaultTunnelIdleTimeout closes a tunnel without traffic in either
// direction: it holds a slot of max_concurrent_requests.
const defaultTunnelIdleTimeout = 5 * time.Minute

// tunnelActivity is the time of the last byte in either direction.
type tunnelActivity struct{ last atomic.Int64 }

func (activity *tunnelActivity) touch() { activity.last.Store(time.Now().UnixNano()) }

func (activity *tunnelActivity) idleFor() time.Duration {
	return time.Since(time.Unix(0, activity.last.Load()))
}

// copyWithIdleTimeout copies until EOF (nil error) or until the whole
// tunnel was idle for idleTimeout. A direction may be quiet while the
// other one is busy (a download); its read deadline is then renewed. The
// kernel cannot splice this way; at WAN speed the copy is not the limit.
func copyWithIdleTimeout(destination io.Writer, source io.Reader, deadlineConnection net.Conn, activity *tunnelActivity, idleTimeout time.Duration) (int64, error) {
	buffer := copyBuffers.Get()
	defer copyBuffers.Put(buffer)
	var total int64
	for {
		_ = deadlineConnection.SetReadDeadline(time.Now().Add(idleTimeout))
		count, readError := source.Read(buffer)
		if count > 0 {
			activity.touch()
			written, writeError := destination.Write(buffer[:count])
			total += int64(written)
			if writeError != nil {
				return total, writeError
			}
		}
		switch {
		case readError == nil:
		case errors.Is(readError, io.EOF):
			return total, nil
		case errors.Is(readError, os.ErrDeadlineExceeded) && activity.idleFor() < idleTimeout:
			// the other direction was busy
		default:
			return total, readError
		}
	}
}

func closeWrite(connection net.Conn) {
	if halfCloser, supported := connection.(interface{ CloseWrite() error }); supported {
		_ = halfCloser.CloseWrite()
		return
	}
	_ = connection.Close()
}
