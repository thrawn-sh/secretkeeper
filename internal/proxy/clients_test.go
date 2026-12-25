// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"io"
	"net/http"
	"strings"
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
// the upgrade is allowed there too.
func TestWebSocketOnHTTPSPath(test *testing.T) {
	upstream, roots := tlsUpstream(test, webSocketUpstream(), false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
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
