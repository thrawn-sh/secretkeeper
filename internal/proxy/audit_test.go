// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// logLines returns the lines of the harness log that contain every part.
func (testHarness *harness) logLines(parts ...string) []string {
	var found []string
lines:
	for line := range strings.SplitSeq(testHarness.logs.String(), "\n") {
		for _, part := range parts {
			if !strings.Contains(line, part) {
				continue lines
			}
		}
		found = append(found, line)
	}
	return found
}

// Every request line says where the request came from: the token names
// the agent, the address is the evidence when a token is used elsewhere.
func TestLinesNameTheSource(test *testing.T) {
	upstream, roots := tlsUpstream(test, &echoHandler{}, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})

	if reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a"); reply.StatusCode != http.StatusOK {
		test.Fatalf("status %d", reply.StatusCode)
	}
	testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "")  // no token
	testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "b") // b is bound to another address
	for _, event := range []string{"access.forwarded", "security.auth_missing", "security.source_mismatch", "access.denied"} {
		if len(testHarness.logLines(`"event":"`+event+`"`, `"source":"127.0.0.1"`)) == 0 {
			test.Errorf("%s without the source address:\n%s", event, testHarness.logs.String())
		}
	}
}

// Repeated denials are summarized per area of the path, so an agent that
// tries one path after another leaves lines for each area, and lines
// without an agent are counted per source address.
func TestDenialsGroupedByPathArea(test *testing.T) {
	upstream, roots := tlsUpstream(test, &echoHandler{}, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})

	for index := range 12 {
		testHarness.get(testHarness.proxyURL(upstream, fmt.Sprintf("/admin/users/%d", index)), "a")
	}
	testHarness.get(testHarness.proxyURL(upstream, "/admin/keys/1"), "a")
	testHarness.get(testHarness.proxyURL(upstream, "/backup"), "a")
	if count := len(testHarness.logLines(`"event":"security.no_rule"`, `"path":"/admin/users/`)); count != 10 {
		test.Errorf("%d lines for /admin/users, want 10", count)
	}
	for _, path := range []string{"/admin/keys/1", "/backup"} {
		if count := len(testHarness.logLines(`"event":"security.no_rule"`, `"path":"`+path+`"`)); count != 1 {
			test.Errorf("%d lines for %s, want 1: another area is counted on its own", count, path)
		}
	}

	details := &requestDetails{agent: "a", source: "10.0.0.5"}
	details.requestTarget, _ = target.Parse("/https/api.example.com/443/admin/users/7?page=2")
	key, group, detail := details.denialGroup("no_rule")
	if key != "a|no_rule|api.example.com:443|/admin/users" {
		test.Errorf("key %q", key)
	}
	if got := fmt.Sprint(group, detail); got != "[reason=no_rule agent=a] [host=api.example.com port=443 path_area=/admin/users]" {
		test.Errorf("attributes %s", got)
	}
	// A rule that logs only its pattern: the pattern is the area.
	details.logPath = "/v1/"
	if key, _, _ = details.denialGroup("plain_with_secret"); key != "a|plain_with_secret|api.example.com:443|/v1/" {
		test.Errorf("key with log_path prefix %q", key)
	}
	// Before the agent is known, the source address takes its place.
	unknown := &requestDetails{source: "10.0.0.5"}
	key, group, detail = unknown.denialGroup("auth_invalid")
	if key != "source 10.0.0.5|auth_invalid" || fmt.Sprint(group, detail) != "[reason=auth_invalid] [source=10.0.0.5]" {
		test.Errorf("without an agent: %q %v %v", key, group, detail)
	}
	// A tunnel has no path, and a long first segment is cut.
	tunnel := &requestDetails{agent: "a", requestTarget: target.Target{Scheme: "connect", Host: "example.org", Port: 443}}
	if key, _, detail = tunnel.denialGroup("not_allowed"); key != "a|not_allowed|example.org:443|" || len(detail) != 2 {
		test.Errorf("tunnel: %q %v", key, detail)
	}
	long := &requestDetails{agent: "a"}
	long.requestTarget, _ = target.Parse("/https/api.example.com/443/" + strings.Repeat("x", 200) + "/y")
	if area := long.pathArea(); len(area) != maximumPathArea {
		test.Errorf("area of %d bytes", len(area))
	}
}

// webSocketUpstream answers every request with a WebSocket handshake and
// echoes one line.
func webSocketUpstream() http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		connection, bufferedConnection, hijackError := http.NewResponseController(responseWriter).Hijack()
		if hijackError != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		line, _ := bufferedConnection.ReadString('\n')
		_, _ = io.WriteString(connection, "echo:"+line)
	})
}

// upgrade asks the proxy for a WebSocket on path and returns the
// connection with the answer's status.
func upgrade(test *testing.T, testHarness *harness, path string) (net.Conn, *bufio.Reader, int) {
	test.Helper()
	connection, dialError := (&net.Dialer{}).DialContext(test.Context(), "tcp", strings.TrimPrefix(testHarness.proxy.URL, "http://"))
	if dialError != nil {
		test.Fatal(dialError)
	}
	test.Cleanup(func() { _ = connection.Close() })
	_, _ = fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: proxy\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nProxy-Authorization: Bearer %s\r\n\r\n",
		path, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), testHarness.tokens["a"])
	reader := bufio.NewReader(connection)
	response, readError := http.ReadResponse(reader, nil)
	if readError != nil {
		test.Fatal(readError)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, response.Body)
	}
	_ = response.Body.Close()
	return connection, reader, response.StatusCode
}

// A tunnel or WebSocket can stay open for hours, and its access line is
// written when it closes. A line when it opens records it in between.
func TestOpenLines(test *testing.T) {
	requestID := regexp.MustCompile(`"request_id":"([0-9a-f]+)"`)

	recording := newRecordingUpstream(test)
	tunnelHarness := egressHarness(test, recording.port(), 0)
	connection, _, status := openTunnel(test, tunnelHarness, "tunnel.test:"+recording.port())
	if status != http.StatusOK {
		test.Fatalf("tunnel: status %d", status)
	}
	if opened := tunnelHarness.logLines(`"event":"access.tunnel_opened"`); len(opened) != 0 {
		test.Errorf("open line before the ClientHello was checked: %v", opened)
	}
	_, _ = connection.Write(clientHelloBytes(test, &tls.Config{ServerName: "tunnel.test", MinVersion: tls.VersionTLS12}))
	waitFor(test, func() bool { return len(tunnelHarness.logLines(`"event":"access.tunnel_opened"`)) == 1 })
	opened := tunnelHarness.logLines(`"event":"access.tunnel_opened"`, `"agent":"a"`, `"host":"tunnel.test"`, `"source":"127.0.0.1"`)
	if len(opened) != 1 || len(tunnelHarness.logLines(`"event":"access.tunneled"`)) != 0 {
		test.Fatalf("while the tunnel is open:\n%s", tunnelHarness.logs.String())
	}
	_ = connection.Close()
	waitFor(test, func() bool { return len(tunnelHarness.logLines(`"event":"access.tunneled"`)) == 1 })
	if closed := tunnelHarness.logLines(`"event":"access.tunneled"`, requestID.FindString(opened[0])); len(closed) != 1 {
		test.Errorf("open and close line do not share the request id:\n%s", tunnelHarness.logs.String())
	}

	upstream, roots := tlsUpstream(test, webSocketUpstream(), false)
	socketHarness := newHarness(test, basicService(upstreamPort(upstream), "    websocket: true"), harnessOptions{roots: roots})
	socket, reader, status := upgrade(test, socketHarness, "/wss/127.0.0.1/"+upstreamPort(upstream)+"/v1/socket")
	if status != http.StatusSwitchingProtocols {
		test.Fatalf("WebSocket: status %d", status)
	}
	opened = socketHarness.logLines(`"event":"access.websocket_opened"`, `"agent":"a"`, `"rule":"up"`, `"path":"/v1/socket"`)
	if len(opened) != 1 || len(socketHarness.logLines(`"event":"access.forwarded"`)) != 0 {
		test.Fatalf("while the WebSocket is open:\n%s", socketHarness.logs.String())
	}
	_, _ = io.WriteString(socket, "hello\n")
	if line, _ := reader.ReadString('\n'); line != "echo:hello\n" {
		test.Errorf("WebSocket: %q", line)
	}
	_ = socket.Close()
	waitFor(test, func() bool { return len(socketHarness.logLines(`"event":"access.forwarded"`)) == 1 })
	if closed := socketHarness.logLines(`"event":"access.forwarded"`, requestID.FindString(opened[0])); len(closed) != 1 {
		test.Errorf("open and close line do not share the request id:\n%s", socketHarness.logs.String())
	}
}

// Without the open line there is no tunnel and no WebSocket.
func TestOpenLinesFailClosed(test *testing.T) {
	recording := newRecordingUpstream(test)
	brokenLog := &failingWriter{}
	tunnelHarness := newHarness(test, fmt.Sprintf("egress:\n  allow: [\"tunnel.test:%s\"]\n", recording.port())+basicService("443", ""), harnessOptions{
		egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, egressHosts: testHostAddresses, extraLogOutput: brokenLog,
	})
	connection, reader, status := openTunnel(test, tunnelHarness, "tunnel.test:"+recording.port())
	if status != http.StatusOK {
		test.Fatalf("tunnel: status %d", status)
	}
	brokenLog.setFail(true)
	_, _ = connection.Write(clientHelloBytes(test, &tls.Config{ServerName: "tunnel.test", MinVersion: tls.VersionTLS12}))
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, readError := io.Copy(io.Discard, reader); readError != nil {
		test.Fatalf("tunnel not closed: %v", readError)
	}
	recording.waitClosed(test)
	if received := recording.receivedBytes(); len(received) != 0 {
		test.Errorf("%d bytes reached the upstream without the open line", len(received))
	}

	upstream, roots := tlsUpstream(test, webSocketUpstream(), false)
	socketLog := &failingWriter{}
	socketHarness := newHarness(test, basicService(upstreamPort(upstream), "    websocket: true"), harnessOptions{roots: roots, extraLogOutput: socketLog})
	socketLog.setFail(true)
	if _, _, status = upgrade(test, socketHarness, "/wss/127.0.0.1/"+upstreamPort(upstream)+"/v1/socket"); status != http.StatusServiceUnavailable {
		test.Errorf("WebSocket without the open line: status %d, want 503", status)
	}
}
