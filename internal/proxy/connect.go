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
func (s *Server) serveConnect(w http.ResponseWriter, r *http.Request, st *state, info *reqInfo) {
	h, ps, err := net.SplitHostPort(r.RequestURI)
	port, perr := strconv.Atoi(ps)
	if err != nil || perr != nil || port < 1 || port > 65535 || strconv.Itoa(port) != ps {
		s.deny(w, info, http.StatusBadRequest, "security.egress_denied", "bad_port", "CONNECT target invalid")
		return
	}
	if net.ParseIP(h) != nil && h != "" && h[0] != '[' && net.ParseIP(h).To4() == nil {
		h = "[" + h + "]"
	}
	host, err := hostmatch.Normalize(h)
	if err != nil {
		s.deny(w, info, http.StatusBadRequest, "security.egress_denied", "bad_host", "CONNECT target invalid")
		return
	}
	info.tg = target.Target{Scheme: "connect", Host: host, Port: port}

	switch {
	case st.cfg.ServiceHost(host):
		s.deny(w, info, http.StatusForbidden, "security.egress_denied", "service_host", "host has a service rule; use the proxy URL form")
		return
	case !st.cfg.EgressAllowed(host, port):
		s.deny(w, info, http.StatusForbidden, "security.egress_denied", "not_allowed", "host not allowed for egress")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	up, err := st.egress.DialContext(ctx, "tcp", info.tg.Authority())
	cancel()
	if err != nil {
		var ssrf *SSRFError
		if errors.As(err, &ssrf) {
			s.deny(w, info, http.StatusForbidden, "security.egress_denied", "private_target", "host resolves to an address that is not allowed")
			return
		}
		s.upstreamError(w, info, err)
		return
	}
	defer func() { _ = up.Close() }()

	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "hijack_failed", "tunnel not possible")
		return
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	s.metrics.Tunnels.Add(1)
	defer s.metrics.Tunnels.Add(-1)

	var in, out int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var src io.Reader = conn
		if n := brw.Reader.Buffered(); n > 0 {
			src = io.MultiReader(io.LimitReader(brw.Reader, int64(n)), conn)
		}
		in, _ = io.Copy(up, src)
		closeWrite(up)
	}()
	go func() {
		defer wg.Done()
		out, _ = io.Copy(conn, up)
		closeWrite(conn)
	}()
	wg.Wait()

	s.metrics.Increment("secretkeeper_tunnels_total", "agent", info.agent)
	_ = s.log.Log(logging.Access, slog.LevelInfo, "access.tunneled", "tunnel closed", append(info.attrs(),
		slog.Int("status", http.StatusOK),
		slog.Int64("bytes_in", in), slog.Int64("bytes_out", out),
		slog.Int64("duration_ms", time.Since(info.start).Milliseconds()))...)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
