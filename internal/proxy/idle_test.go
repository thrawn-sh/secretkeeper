// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A stream has no total timeout, but an upstream that stays silent in the
// middle of a body is cut off: it holds a slot of the agent.
func TestResponseIdleTimeout(test *testing.T) {
	cancelled := make(chan struct{}, 1)
	router := http.NewServeMux()
	router.HandleFunc("/v1/stalls", func(responseWriter http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(responseWriter, "first\n")
		_ = http.NewResponseController(responseWriter).Flush()
		<-request.Context().Done()
		cancelled <- struct{}{}
	})
	router.HandleFunc("/v1/slow", func(responseWriter http.ResponseWriter, _ *http.Request) {
		// Longer than the timeout in total, never silent for that long.
		for range 8 {
			_, _ = io.WriteString(responseWriter, "tick\n")
			_ = http.NewResponseController(responseWriter).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	})
	upstream, roots := tlsUpstream(test, router, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots, responseIdleTimeout: 200 * time.Millisecond})

	if reply, body := testHarness.get(testHarness.proxyURL(upstream, "/v1/slow"), "a"); reply.StatusCode != http.StatusOK || strings.Count(body, "tick\n") != 8 {
		test.Fatalf("a slow stream that keeps sending was cut: %d %q", reply.StatusCode, body)
	}
	if lines := testHarness.logLines(`"event":"upstream.timeout"`); len(lines) != 0 {
		test.Fatalf("idle line for a stream that kept sending: %v", lines)
	}

	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/stalls"), nil)
	request.Header.Set("Proxy-Authorization", "Bearer "+testHarness.tokens["a"])
	started := time.Now()
	response, roundTripError := http.DefaultTransport.RoundTrip(request)
	if roundTripError != nil {
		test.Fatal(roundTripError)
	}
	defer func() { _ = response.Body.Close() }()
	reader := bufio.NewReader(response.Body)
	if line, _ := reader.ReadString('\n'); line != "first\n" {
		test.Fatalf("first line %q", line)
	}
	// The rest never comes: the proxy cuts the response instead of ending
	// it, so the client does not take it for complete.
	if rest, readError := io.ReadAll(reader); readError == nil {
		test.Errorf("the stalled response ended cleanly with %q", rest)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		test.Errorf("cut after %v", elapsed)
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		test.Error("the upstream request was not cancelled")
	}
	waitFor(test, func() bool {
		return len(testHarness.logLines(`"event":"access.forwarded"`, `"path":"/v1/stalls"`)) == 1
	})
	if lines := testHarness.logLines(`"event":"upstream.timeout"`, `"reason":"idle"`, `"path":"/v1/stalls"`, `"rule":"up"`); len(lines) != 1 {
		test.Errorf("idle line:\n%s", testHarness.logs.String())
	}
	// The slot of the agent is free again.
	waitFor(test, func() bool { return testHarness.server.limiter.active["a"].Load() == 0 })
}

// The same setting bounds how long an upstream may take for its response
// header: silence is silence, before the header or in the middle of a body.
func TestResponseHeaderTimeout(test *testing.T) {
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		<-request.Context().Done()
	}), false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots, responseIdleTimeout: 200 * time.Millisecond})
	started := time.Now()
	reply, body := testHarness.get(testHarness.proxyURL(upstream, "/v1/silent"), "a")
	if reply.StatusCode != http.StatusGatewayTimeout || !strings.Contains(body, "upstream timeout") {
		test.Fatalf("status %d: %s", reply.StatusCode, body)
	}
	if elapsed := time.Since(started); elapsed < 200*time.Millisecond || elapsed > 5*time.Second {
		test.Errorf("answered after %v", elapsed)
	}
	if lines := testHarness.logLines(`"event":"upstream.timeout"`, `"reason":"timeout"`, `"path":"/v1/silent"`); len(lines) != 1 {
		test.Errorf("timeout line:\n%s", testHarness.logs.String())
	}
}

// A WebSocket without traffic in either direction is closed like a tunnel;
// one busy direction keeps it open.
func TestWebSocketIdleTimeout(test *testing.T) {
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		connection, _, hijackError := http.NewResponseController(responseWriter).Hijack()
		if hijackError != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		if strings.HasSuffix(request.URL.Path, "/busy") {
			for range 10 {
				_, _ = io.WriteString(connection, "tick\n")
				time.Sleep(50 * time.Millisecond)
			}
			_, _ = io.WriteString(connection, "done\n")
		}
		_, _ = io.Copy(io.Discard, connection)
	}), false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), "    websocket: true"), harnessOptions{roots: roots, tunnelIdleTimeout: 200 * time.Millisecond})
	base := "/wss/127.0.0.1/" + upstreamPort(upstream) + "/v1/"

	// The agent sends nothing for longer than the timeout, the upstream
	// keeps sending: the WebSocket stays.
	busy, busyReader, status := upgrade(test, testHarness, base+"busy")
	if status != http.StatusSwitchingProtocols {
		test.Fatalf("status %d", status)
	}
	_ = busy.SetReadDeadline(time.Now().Add(5 * time.Second))
	received := ""
	for !strings.HasSuffix(received, "done\n") {
		line, readError := busyReader.ReadString('\n')
		if readError != nil {
			test.Fatalf("WebSocket with a busy upstream closed after %q: %v", received, readError)
		}
		received += line
	}

	// Then both sides are silent: closed.
	started := time.Now()
	if _, readError := io.Copy(io.Discard, busyReader); readError != nil {
		test.Fatalf("idle WebSocket not closed: %v", readError)
	}
	if elapsed := time.Since(started); elapsed < 150*time.Millisecond {
		test.Errorf("closed after %v, before the timeout", elapsed)
	}
	waitFor(test, func() bool { return len(testHarness.logLines(`"event":"access.forwarded"`, `"status":101`)) == 1 })
	waitFor(test, func() bool { return testHarness.server.limiter.active["a"].Load() == 0 })
}
