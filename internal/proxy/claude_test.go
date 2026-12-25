// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// claudeBinaryVariable names the Claude Code binary for TestClaudeCode.
const claudeBinaryVariable = "SECRETKEEPER_TEST_CLAUDE"

// stubAnswer is the text the stub of the Anthropic API answers with.
const stubAnswer = "greetings from the stub upstream"

// anthropicStub is a stub of the Anthropic Messages API: an event stream
// or a JSON answer for POST /v1/messages, a count for
// /v1/messages/count_tokens. It records what it was asked.
type anthropicStub struct {
	mutex    sync.Mutex
	requests []stubRequest
}

type stubRequest struct {
	method, path string
	header       http.Header
	stream       bool
}

func (stub *anthropicStub) recorded() []stubRequest {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return append([]stubRequest(nil), stub.requests...)
}

func (stub *anthropicStub) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	var parsed struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	body, _ := io.ReadAll(request.Body)
	_ = json.Unmarshal(body, &parsed)
	stub.mutex.Lock()
	stub.requests = append(stub.requests, stubRequest{method: request.Method, path: request.URL.Path, header: request.Header.Clone(), stream: parsed.Stream})
	stub.mutex.Unlock()
	model, _ := json.Marshal(parsed.Model)
	switch {
	case request.Method != http.MethodPost:
		http.NotFound(responseWriter, request)
	case request.URL.Path == "/v1/messages/count_tokens":
		responseWriter.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(responseWriter, `{"input_tokens":12}`)
	case request.URL.Path != "/v1/messages":
		http.NotFound(responseWriter, request)
	case parsed.Stream:
		responseWriter.Header().Set("Content-Type", "text/event-stream")
		controller := http.NewResponseController(responseWriter)
		event := func(name, data string) {
			_, _ = fmt.Fprintf(responseWriter, "event: %s\ndata: %s\n\n", name, data)
			_ = controller.Flush()
		}
		event("message_start", `{"type":"message_start","message":{"id":"msg_stub","type":"message","role":"assistant","model":`+string(model)+
			`,"content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":1}}}`)
		event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
		for _, word := range strings.SplitAfter(stubAnswer, " ") {
			text, _ := json.Marshal(word)
			event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+string(text)+`}}`)
		}
		event("content_block_stop", `{"type":"content_block_stop","index":0}`)
		event("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":5}}`)
		event("message_stop", `{"type":"message_stop"}`)
	default:
		responseWriter.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(responseWriter, `{"id":"msg_stub","type":"message","role":"assistant","model":`+string(model)+
			`,"content":[{"type":"text","text":"`+stubAnswer+`"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5}}`)
	}
}

// TestClaudeCode runs Claude Code against a stub of the Anthropic API
// through the proxy: a base URL in proxy form over plain HTTP, the agent
// token in place of the API key, an answer that arrives as a stream.
//
// It needs the client, so it only runs when asked for:
//
//	SECRETKEEPER_TEST_CLAUDE="$(command -v claude)" go test -run TestClaudeCode ./internal/proxy/
//
// Claude Code gets an empty home directory and no other variable than the
// ones below, so it finds no login of its own. HTTPS_PROXY points at the
// proxy as well, which allows no egress here: a host the client wants
// besides its base URL shows up as a security.egress_denied line.
func TestClaudeCode(test *testing.T) {
	binary := os.Getenv(claudeBinaryVariable)
	if binary == "" {
		test.Skip("set " + claudeBinaryVariable + " to the claude binary to run this test")
	}
	stub := &anthropicStub{}
	upstream, roots := tlsUpstream(test, stub, true)
	testHarness := newHarness(test, fmt.Sprintf(`services:
  - name: anthropic
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/anthropic
    private_cidrs: [127.0.0.1/32]
    inject: [{header: x-api-key, value: "{secret}"}]
    methods: [POST]
    paths: [/v1/messages, /v1/messages/count_tokens]
`, upstreamPort(upstream)), harnessOptions{roots: roots})

	home := test.TempDir()
	runContext, cancel := context.WithTimeout(test.Context(), 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(runContext, binary, "-p", "Reply with one word.") // #nosec G204 -- the binary the test was asked to run
	command.Dir = test.TempDir()
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "CLAUDE_CONFIG_DIR=" + filepath.Join(home, ".claude"), "TERM=dumb",
		"ANTHROPIC_BASE_URL=" + testHarness.proxy.URL + "/https/127.0.0.1/" + upstreamPort(upstream),
		"ANTHROPIC_API_KEY=" + testHarness.tokens["a"],
		"HTTPS_PROXY=http://agent:" + testHarness.tokens["a"] + "@" + strings.TrimPrefix(testHarness.proxy.URL, "http://"),
		"NO_PROXY=127.0.0.1,localhost",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_TELEMETRY=1", "DISABLE_AUTOUPDATER=1", "DISABLE_ERROR_REPORTING=1",
	}
	output, runError := command.CombinedOutput()
	if found := leaks(string(output), knownSecretValues()); len(found) > 0 {
		test.Errorf("CANARY LEAK in the output of the client: %v", found)
	}
	if runError != nil {
		test.Fatalf("claude: %v\n%s\nproxy log:\n%s", runError, output, testHarness.logs.String())
	}
	if !strings.Contains(string(output), stubAnswer) {
		test.Errorf("the answer of the stub is not in the output: %s", output)
	}

	// Every request reached the stub with the real key and without the
	// agent token; the answer was asked for as a stream.
	messages, streamed := 0, false
	for _, received := range stub.recorded() {
		test.Logf("the client sent %s %s (stream: %v, %s)", received.method, received.path, received.stream, received.header.Get("User-Agent"))
		if received.path == "/v1/messages" {
			messages++
			streamed = streamed || received.stream
		}
		if key := received.header.Get("X-Api-Key"); key != canary+"-anthropic" {
			test.Errorf("%s %s reached the stub with x-api-key %q, not the secret", received.method, received.path, key)
		}
		for name, values := range received.header {
			if strings.Contains(strings.Join(values, " "), "skp_") {
				test.Errorf("%s %s: the agent token reached the stub in %s", received.method, received.path, name)
			}
		}
	}
	if messages == 0 || !streamed {
		test.Errorf("%d requests for /v1/messages, streamed: %v", messages, streamed)
	}
	if lines := testHarness.logLines(`"event":"access.forwarded"`, `"path":"/v1/messages"`, `"status":200`, `"rule":"anthropic"`); len(lines) == 0 {
		test.Errorf("no access line for the request:\n%s", testHarness.logs.String())
	}
	// What the client asked for beyond the rule, on the base URL or as a
	// tunnel to another host, is denied and logged; it is reported here,
	// since a new version may ask for more.
	for _, line := range testHarness.logLines(`"class":"security"`) {
		test.Logf("security line: %s", line)
	}
	if strings.Contains(testHarness.logs.String(), "security.secret_redacted") {
		test.Error("a secret came back from the stub")
	}

	// The same rule serves the token count the client asks for in longer
	// sessions.
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodPost, testHarness.proxyURL(upstream, "/v1/messages/count_tokens"), strings.NewReader(`{"model":"stub","messages":[]}`))
	request.Header.Set("X-Api-Key", testHarness.tokens["a"])
	if reply, body := testHarness.send(request, ""); reply.StatusCode != http.StatusOK || !strings.Contains(body, `"input_tokens":12`) {
		test.Errorf("count_tokens: status %d: %s", reply.StatusCode, body)
	}
}
