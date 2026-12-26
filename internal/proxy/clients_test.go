// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// API clients send their key in the header of their API, and the agent
// token takes the place of the key: x-api-key (Anthropic), Authorization
// (OpenAI and compatible), x-goog-api-key (Gemini), api-key (Azure OpenAI).
// Whichever carried it, the token does not reach the upstream.
func TestAgentTokenHeaders(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, recorder, false)
	testHarness := newHarness(test, credentialServices(upstreamPort(upstream)), harnessOptions{roots: roots})
	token := testHarness.tokens["a"]
	for name, value := range map[string]string{
		"Proxy-Authorization": "Bearer " + token,
		"X-Api-Key":           token,
		"Authorization":       "Bearer " + token,
		"X-Goog-Api-Key":      token,
		"Api-Key":             token,
	} {
		request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/strict/x"), nil)
		request.Header.Set(name, value)
		if response, body := testHarness.send(request, ""); response.StatusCode != http.StatusOK {
			test.Errorf("token in %s: status %d: %s", name, response.StatusCode, body)
			continue
		}
		received := recorder.recorded()
		last := received[len(received)-1]
		if got := last.header.Get("X-Api-Key"); got != canary+"-up" {
			test.Errorf("token in %s: the upstream got X-Api-Key %q, not the secret", name, got)
		}
		for headerName, values := range last.header {
			if strings.Contains(strings.Join(values, " "), "skp_") {
				test.Errorf("token in %s: it reached the upstream in %s", name, headerName)
			}
		}
	}
	if strings.Contains(testHarness.logs.String(), "credential_dropped") {
		test.Errorf("agent token reported as a credential: %s", testHarness.logs.String())
	}
	// A header that is not searched does not identify the agent.
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/strict/x"), nil)
	request.Header.Set("X-Custom-Key", token)
	if response, _ := testHarness.send(request, ""); response.StatusCode != http.StatusProxyAuthRequired {
		test.Errorf("token in an unknown header: status %d", response.StatusCode)
	}
}

// A client that derives its WebSocket URL from an HTTP base URL keeps
// /https/ in the path. The rule for an https target covers wss anyway, so
// a rule that allows WebSockets allows the upgrade there too.
func TestWebSocketOnHTTPSPath(test *testing.T) {
	upstream, roots := tlsUpstream(test, webSocketUpstream(), false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), "    websocket: true"), harnessOptions{roots: roots})
	for _, scheme := range []string{"https", "wss"} {
		socket, reader, status := upgrade(test, testHarness, "/"+scheme+"/127.0.0.1/"+upstreamPort(upstream)+"/v1/socket")
		if status != http.StatusSwitchingProtocols {
			test.Fatalf("/%s/: status %d", scheme, status)
		}
		_, _ = io.WriteString(socket, "hello\n")
		if line, _ := reader.ReadString('\n'); line != "echo:hello\n" {
			test.Errorf("/%s/: %q", scheme, line)
		}
		_ = socket.Close()
	}
	// The rule still decides: no upgrade on a path it does not allow.
	if _, _, status := upgrade(test, testHarness, "/https/127.0.0.1/"+upstreamPort(upstream)+"/v2/socket"); status != http.StatusForbidden {
		test.Errorf("upgrade outside the rule: status %d", status)
	}
}

// After the upgrade the proxy passes bytes through without reading them,
// so nothing of a WebSocket is scanned for secrets. A rule therefore allows
// one only when it says so, and the rule that handles the request decides.
func TestWebSocketNeedsRule(test *testing.T) {
	var upgrades atomic.Int64
	socketHandler := webSocketUpstream()
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Upgrade") == "" {
			_, _ = io.WriteString(responseWriter, "plain")
			return
		}
		upgrades.Add(1)
		socketHandler.ServeHTTP(responseWriter, request)
	}), false)
	port := upstreamPort(upstream)
	testHarness := newHarness(test, fmt.Sprintf(`services:
  - name: up
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/up
    private_cidrs: [127.0.0.1/32]
    inject:
      - header: X-Api-Key
        value: "{secret}"
    rules:
      - name: socket
        websocket: true
        methods: [GET]
        paths: [/v1/socket]
      - name: rest
        methods: [GET, POST]
        paths: [/v1/]
`, port), harnessOptions{roots: roots})

	// The rule that says so opens one.
	socket, reader, status := upgrade(test, testHarness, "/wss/127.0.0.1/"+port+"/v1/socket")
	if status != http.StatusSwitchingProtocols {
		test.Fatalf("rule with websocket: status %d", status)
	}
	_, _ = io.WriteString(socket, "hello\n")
	if line, _ := reader.ReadString('\n'); line != "echo:hello\n" {
		test.Errorf("rule with websocket: %q", line)
	}
	_ = socket.Close()

	// The other rule serves the same host and refuses, whichever scheme
	// the proxy URL names, and the upstream never sees the request.
	for _, scheme := range []string{"wss", "https"} {
		if _, _, status := upgrade(test, testHarness, "/"+scheme+"/127.0.0.1/"+port+"/v1/other"); status != http.StatusForbidden {
			test.Fatalf("/%s/ on a rule without websocket: status %d", scheme, status)
		}
	}
	// What the agent is told (the whole answer is read here, so only after
	// the status above: an open WebSocket would never end).
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxy.URL+"/wss/127.0.0.1/"+port+"/v1/other", nil)
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	if response, body := testHarness.send(request, "a"); response.StatusCode != http.StatusForbidden || !strings.Contains(body, `"code":"websocket_not_allowed"`) {
		test.Errorf("answer on a rule without websocket: status %d, body %s", response.StatusCode, body)
	}
	if count := upgrades.Load(); count != 1 {
		test.Errorf("%d upgrade requests reached the upstream, want 1", count)
	}
	denied := testHarness.logLines(`"event":"security.upgrade_denied"`, `"reason":"websocket_not_allowed"`, `"rule":"up/rest"`, `"path":"/v1/other"`)
	if len(denied) != 3 {
		test.Errorf("%d denial lines, want 3:\n%s", len(denied), testHarness.logs.String())
	}

	// An ordinary request on that rule is not affected.
	if response, body := testHarness.get(testHarness.proxyURL(upstream, "/v1/other"), "a"); response.StatusCode != http.StatusOK || body != "plain" {
		test.Errorf("plain request: status %d, body %q", response.StatusCode, body)
	}
}
