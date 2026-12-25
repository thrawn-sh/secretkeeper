// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingHandler keeps every request the upstream received, with its body.
type recordingHandler struct {
	mutex    sync.Mutex
	requests []recordedRequest
}

type recordedRequest struct {
	path   string
	query  string
	header http.Header
	body   string
}

func (handler *recordingHandler) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)
	handler.mutex.Lock()
	handler.requests = append(handler.requests, recordedRequest{
		path: request.URL.EscapedPath(), query: request.URL.RawQuery, header: request.Header.Clone(), body: string(body),
	})
	handler.mutex.Unlock()
	responseWriter.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(responseWriter, "ok")
}

func (handler *recordingHandler) recorded() []recordedRequest {
	handler.mutex.Lock()
	defer handler.mutex.Unlock()
	return append([]recordedRequest(nil), handler.requests...)
}

// The agent cannot make the proxy expand placeholders: {secret} is only
// replaced in the configuration's inject values, never in what the agent
// sends (body, headers, path, query).
func TestAgentPlaceholdersAreNotExpanded(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, recorder, true)
	// Cookie is a credential header: the rule lets it through for this test.
	testHarness := newHarness(test, basicService(upstreamPort(upstream), "    forward_credentials: [Cookie]"), harnessOptions{roots: roots})

	const placeholders = "{secret} {secret.up} {SECRET} %7Bsecret%7D {{secret}}"
	const rawQuery = "q={secret}&encoded=%7Bsecret%7D"
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodPost,
		testHarness.proxyURL(upstream, "/v1/%7Bsecret%7D?"+rawQuery), strings.NewReader(placeholders))
	request.Header.Set("Content-Type", "text/plain")
	request.Header.Set("X-Custom", placeholders)
	request.Header.Set("Cookie", "session={secret}")
	response, body := testHarness.send(request, "a")
	if response.StatusCode != http.StatusOK {
		test.Fatalf("status %d: %s", response.StatusCode, body)
	}

	received := recorder.recorded()
	if len(received) != 1 {
		test.Fatalf("%d upstream requests", len(received))
	}
	got := received[0]
	if got.body != placeholders {
		test.Errorf("body changed: %q", got.body)
	}
	if got.header.Get("X-Custom") != placeholders || got.header.Get("Cookie") != "session={secret}" {
		test.Errorf("headers changed: %q %q", got.header.Get("X-Custom"), got.header.Get("Cookie"))
	}
	if got.path != "/v1/%7Bsecret%7D" || got.query != rawQuery {
		test.Errorf("path or query changed: %q ? %q", got.path, got.query)
	}
	values := knownSecretValues()
	everything := got.body + got.path + got.query + got.header.Get("X-Custom") + got.header.Get("Cookie")
	if found := leaks(everything, values); len(found) > 0 {
		test.Errorf("secret expanded from agent input: %v", found)
	}
	// The injected header is the only place the secret appears.
	if got.header.Get("X-Api-Key") != canary+"-up" {
		test.Error("injection missing")
	}
}

// Request smuggling: the agent tries to make the upstream see a request
// it did not send through the proxy (e.g. one that swallows the next
// request, injected header included, into a body it can read later).
// The proxy parses the agent's request itself and writes a new one
// upstream with its own framing, so the upstream only ever sees requests
// the proxy forwarded, each with exactly the body the proxy parsed.
func TestRequestSmugglingDoesNotReachUpstream(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, recorder, false) // HTTP/1.1 upstream
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	parsed, _ := url.Parse(upstream.URL)
	forwardPath := "/https/" + parsed.Hostname() + "/" + parsed.Port() + "/v1/x"
	token := testHarness.tokens["a"]
	// A complete request in upstream form, as the agent would like the
	// upstream to see it: it would swallow the next request into its body.
	smuggled := "POST /v1/smuggled HTTP/1.1\r\nHost: " + parsed.Host + "\r\nContent-Type: text/plain\r\nContent-Length: 400\r\n\r\ncaptured="
	head := func(framing string) string {
		return "POST " + forwardPath + " HTTP/1.1\r\nHost: proxy\r\nProxy-Authorization: Bearer " + token + "\r\n" + framing
	}

	testCases := []struct {
		name    string
		raw     string
		refused bool // the proxy must answer 4xx/5xx instead of forwarding
	}{
		{"content-length and chunked", head("Content-Length: " + strconv.Itoa(5+len(smuggled)) + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + smuggled), false},
		{"two content-lengths", head("Content-Length: 0\r\nContent-Length: " + strconv.Itoa(len(smuggled)) + "\r\n\r\n" + smuggled), true},
		{"content-length list", head("Content-Length: 0, " + strconv.Itoa(len(smuggled)) + "\r\n\r\n" + smuggled), true},
		{"obfuscated transfer-encoding", head("Transfer-Encoding: xchunked\r\nContent-Length: 0\r\n\r\n" + smuggled), true},
		{"chunked twice", head("Transfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n" + smuggled), true},
		{"bare LF line ends", strings.ReplaceAll(head("Content-Length: 0\r\n\r\n"), "\r\n", "\n") + smuggled, false},
		{"request inside the body", head("Content-Length: " + strconv.Itoa(len(smuggled)) + "\r\n\r\n" + smuggled), false},
	}
	for _, testCase := range testCases {
		status := sendRaw(test, testHarness.proxy.Listener.Addr().String(), testCase.raw)
		if testCase.refused && (status == "" || status[0] == '2') {
			test.Errorf("%s: forwarded (status %q), want a refusal", testCase.name, status)
		}
	}

	// Forwarded: the three requests the proxy accepted (chunked, bare LF,
	// request inside the body), the last with the smuggled text as its body.
	if received := recorder.recorded(); len(received) != 3 || received[2].body != smuggled {
		test.Errorf("upstream received %d requests, want 3 with the smuggled text only as a body", len(received))
	}
	for _, request := range recorder.recorded() {
		if request.path != "/v1/x" {
			test.Errorf("upstream received a request the proxy did not forward: %s", request.path)
		}
		if strings.Contains(request.body, "captured=") && !strings.HasSuffix(request.body, "captured=") {
			test.Errorf("upstream body continues past the agent's request: %q", request.body)
		}
		if found := leaks(request.body, knownSecretValues()); len(found) > 0 {
			test.Errorf("secret in an upstream body: %v", found)
		}
	}
}

// sendRaw writes raw bytes to the proxy and returns the status code of the
// first response ("" if none came).
func sendRaw(test *testing.T, address, raw string) string {
	test.Helper()
	var dialer net.Dialer
	connection, dialError := dialer.DialContext(test.Context(), "tcp", address)
	if dialError != nil {
		test.Fatal(dialError)
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, writeError := io.WriteString(connection, raw); writeError != nil {
		return ""
	}
	statusLine, _ := bufio.NewReader(connection).ReadString('\n')
	// Give the proxy time to forward anything it would forward after the
	// first response (a second request on the same connection).
	time.Sleep(200 * time.Millisecond)
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}
