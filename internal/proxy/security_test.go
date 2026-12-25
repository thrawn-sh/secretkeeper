// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// uriRecorder remembers the request URIs the upstream received.
type uriRecorder struct {
	mutex sync.Mutex
	uris  []string
}

func (recorder *uriRecorder) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	recorder.mutex.Lock()
	recorder.uris = append(recorder.uris, request.RequestURI)
	recorder.mutex.Unlock()
	_, _ = io.WriteString(responseWriter, "ok")
}

func (recorder *uriRecorder) last() string {
	recorder.mutex.Lock()
	defer recorder.mutex.Unlock()
	if len(recorder.uris) == 0 {
		return ""
	}
	return recorder.uris[len(recorder.uris)-1]
}

// rawStatus sends a request line as written, without client-side
// escaping, and returns the status.
func rawStatus(test *testing.T, testHarness *harness, method, requestTarget string) int {
	test.Helper()
	proxyAddress, _ := url.Parse(testHarness.proxy.URL)
	connection, dialError := (&net.Dialer{}).DialContext(test.Context(), "tcp", proxyAddress.Host)
	if dialError != nil {
		test.Fatal(dialError)
	}
	defer func() { _ = connection.Close() }()
	_, _ = fmt.Fprintf(connection, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n",
		method, requestTarget, proxyAddress.Host, testHarness.tokens["a"])
	response, readError := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: method})
	if readError != nil {
		test.Fatal(readError)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func TestEncodedSlashAndWildcards(test *testing.T) {
	recorder := &uriRecorder{}
	upstream, roots := tlsUpstream(test, recorder, false)
	port := upstreamPort(upstream)
	testHarness := newHarness(test, fmt.Sprintf(`services:
  - name: up
    agents: [a]
    target: https://127.0.0.1:%s
    private_cidrs: [127.0.0.1/32]
    inject: []
    rules:
      - name: items
        methods: [GET]
        paths: [/v1/items/*, /v1/star/%%2A]
      - name: gitlab
        allow_encoded_slash: true
        methods: [GET]
        paths: [/v2/projects/*/issues]
      - name: forge
        methods: ["*"]
        paths: [/forge/]
`, port), harnessOptions{roots: roots})
	base := "/https/127.0.0.1/" + port
	testCases := []struct {
		requestTarget string
		wantStatus    int
		wantUpstream  string // RequestURI the upstream sees; "" when not forwarded
	}{
		{"/v1/items/abc", 200, "/v1/items/abc"},
		{"/v1/items/%C3%A4", 200, "/v1/items/%C3%A4"},
		{"/v1/items/a%2Fadmin%2Fdelete", 403, ""},
		{"/v1/items/a%5Cadmin", 403, ""},
		// Go would escape these again and turn %2F into a real slash.
		{"/v1/items/a%2Fadmin%2Fdelete{", 400, ""},
		{"/v1/items/abc|", 400, ""},
		{"/v1/items/a\"b", 400, ""},
		{"/v1/items/a^b", 400, ""},
		{"/v1/items/a`b", 400, ""},
		{"/v1/items/\xc3\xa4", 400, ""},
		// %2A in a pattern is a literal asterisk, not a wildcard.
		{"/v1/star/%2A", 200, "/v1/star/%2A"},
		{"/v1/star/x", 403, ""},
		// allow_encoded_slash: the encoded slash reaches the upstream as is.
		{"/v2/projects/group%2Fproject/issues", 200, "/v2/projects/group%2Fproject/issues"},
		{"/v2/projects/plain/issues", 200, "/v2/projects/plain/issues"},
	}
	for _, testCase := range testCases {
		test.Run(testCase.requestTarget, func(test *testing.T) {
			before := recorder.last()
			status := rawStatus(test, testHarness, http.MethodGet, base+testCase.requestTarget)
			if status != testCase.wantStatus {
				test.Fatalf("status %d, want %d", status, testCase.wantStatus)
			}
			if testCase.wantUpstream != "" && recorder.last() != testCase.wantUpstream {
				test.Fatalf("upstream saw %q, want %q", recorder.last(), testCase.wantUpstream)
			}
			if testCase.wantUpstream == "" && recorder.last() != before {
				test.Fatalf("forwarded: %q", recorder.last())
			}
		})
	}

	// A broad rule never lets a push through as a plain POST, also when
	// the git path is hidden behind an encoded slash.
	for _, requestTarget := range []string{"/forge/org/repo.git%2Fgit-receive-pack", "/forge/org/repo.git%2Finfo%2Frefs?service=git-receive-pack"} {
		method := http.MethodPost
		if strings.Contains(requestTarget, "info") {
			method = http.MethodGet
		}
		before := recorder.last()
		if status := rawStatus(test, testHarness, method, base+requestTarget); status != http.StatusForbidden || recorder.last() != before {
			test.Errorf("%s: status %d, upstream %q", requestTarget, status, recorder.last())
		}
	}
}

func TestTraceIsNeverForwarded(test *testing.T) {
	recorder := &uriRecorder{}
	upstream, roots := tlsUpstream(test, recorder, false)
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
    methods: ["*"]
    paths: [/]
`, port), harnessOptions{roots: roots})
	for _, method := range []string{"TRACE", "TRACK"} {
		if status := rawStatus(test, testHarness, method, "/https/127.0.0.1/"+port+"/x"); status != http.StatusForbidden || recorder.last() != "" {
			test.Errorf("%s: status %d, upstream %q", method, status, recorder.last())
		}
	}
	if !strings.Contains(testHarness.logs.String(), `"reason":"method_not_allowed"`) {
		test.Errorf("logs: %s", testHarness.logs.String())
	}
}

func TestEveryResponseIsScanned(test *testing.T) {
	secretValue := canary + "-up"
	router := http.NewServeMux()
	router.HandleFunc("/plain/echo", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(responseWriter, "stored="+secretValue)
	})
	router.HandleFunc("/v1/octet", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(responseWriter, "raw="+secretValue)
	})
	router.HandleFunc("/v1/raw", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/vnd.github.raw")
		_, _ = io.WriteString(responseWriter, "raw="+secretValue)
	})
	router.HandleFunc("/v1/two-types", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Add("Content-Type", "image/png")
		responseWriter.Header().Add("Content-Type", "text/plain")
		_, _ = io.WriteString(responseWriter, "two="+secretValue)
	})
	router.HandleFunc("/v1/png", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "image/png")
		_, _ = io.WriteString(responseWriter, "png-data")
	})
	router.HandleFunc("/v1/png-br", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "image/png")
		responseWriter.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(responseWriter, "binary")
	})
	router.HandleFunc("/v1/redirect", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/html")
		responseWriter.Header().Set("Content-Encoding", "gzip")
		responseWriter.Header().Set("Location", "/v1/png")
		responseWriter.WriteHeader(http.StatusFound)
	})
	router.HandleFunc("/v1/range", func(responseWriter http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(responseWriter, "range="+request.Header.Get("Range")+";if-range="+request.Header.Get("If-Range"))
	})
	upstream, roots := tlsUpstream(test, router, false)
	port := upstreamPort(upstream)
	testHarness := newHarness(test, basicService(port, "")+fmt.Sprintf(`  - name: plain
    agents: [a]
    target: https://127.0.0.1:%s
    private_cidrs: [127.0.0.1/32]
    inject: []
    methods: [GET]
    paths: [/plain/]
`, port), harnessOptions{roots: roots})

	testCases := []struct{ path, want string }{
		{"/plain/echo", "stored=[REDACTED:up]"}, // rule without a secret, same host
		{"/v1/octet", "raw=[REDACTED:up]"},
		{"/v1/raw", "raw=[REDACTED:up]"},
		{"/v1/two-types", "two=[REDACTED:up]"},
		{"/v1/png", "png-data"},  // binary types pass unchanged
		{"/v1/png-br", "binary"}, // nor unpacked
	}
	for _, testCase := range testCases {
		response, body := testHarness.get(testHarness.proxyURL(upstream, testCase.path), "a")
		if response.StatusCode != http.StatusOK || body != testCase.want {
			test.Errorf("%s: %d %q, want %q", testCase.path, response.StatusCode, body, testCase.want)
		}
	}

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/redirect"), nil)
	request.Header.Set("Proxy-Authorization", "Bearer "+testHarness.tokens["a"])
	response, requestError := client.Do(request)
	if requestError != nil {
		test.Fatal(requestError)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusFound {
		test.Errorf("empty gzip redirect: %d", response.StatusCode)
	}

	request, _ = http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/range"), nil)
	request.Header.Set("Range", "bytes=0-3")
	request.Header.Set("If-Range", `"etag"`)
	if _, body := testHarness.send(request, "a"); body != "range=;if-range=" {
		test.Errorf("range forwarded: %q", body)
	}
}

func TestScannedTypes(test *testing.T) {
	for _, contentType := range []string{"", "text/plain", "application/json", "application/octet-stream", "application/vnd.github.raw",
		"message/http", "multipart/byteranges; boundary=x", "image/svg+xml", "not a type"} {
		if !scanned([]string{contentType}) {
			test.Errorf("%q not scanned", contentType)
		}
	}
	for _, contentType := range []string{"application/x-git-upload-pack-result", "image/png", "video/mp4", "application/zip", "application/gzip", "font/woff2"} {
		if scanned([]string{contentType}) {
			test.Errorf("%q scanned", contentType)
		}
	}
	if !scanned(nil) || !scanned([]string{"image/png", "image/png"}) {
		test.Error("missing or repeated type not scanned")
	}
}

// The agent gets exactly one request id, never the upstream's.
func TestSingleRequestID(test *testing.T) {
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set(RequestIDHeader, "from-upstream")
		_, _ = io.WriteString(responseWriter, "ok")
	}), false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	response, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	if ids := response.Header.Values(RequestIDHeader); len(ids) != 1 || ids[0] == "from-upstream" {
		test.Fatalf("request ids: %q", ids)
	}
}

// A TLS alert from the upstream is a TLS failure, not a connect failure.
func TestUpstreamTLSAlert(test *testing.T) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	upstream.Config.ErrorLog = log.New(io.Discard, "", 0)
	upstream.StartTLS()
	test.Cleanup(upstream.Close)
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	response, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	logs := testHarness.logs.String()
	if response.StatusCode != http.StatusBadGateway || !strings.Contains(logs, `"event":"upstream.tls_failed"`) || !strings.Contains(logs, `"reason":"alert_`) {
		test.Fatalf("status %d: %s", response.StatusCode, logs)
	}
}

// rawChunks sends one GET through the proxy on a connection of its own and
// returns the sizes of the HTTP chunks of the response, and the body.
func rawChunks(test *testing.T, testHarness *harness, requestTarget string) ([]int, string) {
	test.Helper()
	proxyAddress, _ := url.Parse(testHarness.proxy.URL)
	connection, dialError := (&net.Dialer{}).DialContext(test.Context(), "tcp", proxyAddress.Host)
	if dialError != nil {
		test.Fatal(dialError)
	}
	defer func() { _ = connection.Close() }()
	_, _ = fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\nConnection: close\r\n\r\n",
		requestTarget, proxyAddress.Host, testHarness.tokens["a"])
	reader := bufio.NewReader(connection)
	chunked := false
	for {
		line, readError := reader.ReadString('\n')
		if readError != nil {
			test.Fatalf("headers: %v", readError)
		}
		if strings.EqualFold(strings.TrimSpace(line), "Transfer-Encoding: chunked") {
			chunked = true
		}
		if line == "\r\n" {
			break
		}
	}
	if !chunked {
		test.Fatal("response is not chunked")
	}
	var sizes []int
	var body strings.Builder
	for {
		line, readError := reader.ReadString('\n')
		if readError != nil {
			test.Fatalf("chunk size: %v", readError)
		}
		size, parseError := strconv.ParseInt(strings.TrimSpace(line), 16, 32)
		if parseError != nil {
			test.Fatalf("chunk size %q: %v", line, parseError)
		}
		if size == 0 {
			return sizes, body.String()
		}
		data := make([]byte, size+2) // the chunk and its CRLF
		if _, readError := io.ReadFull(reader, data); readError != nil {
			test.Fatalf("chunk: %v", readError)
		}
		sizes = append(sizes, int(size))
		body.Write(data[:size])
	}
}

// The way a response is cut into chunks must not depend on whether its end
// could be the start of a secret. Otherwise an agent that gets text of its
// choice returned could confirm a guess at a secret piece by piece, also
// for the secrets of other agents: every response is scanned for all.
func TestChunkSizesIndependentOfSecrets(test *testing.T) {
	files, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(responseWriter, request.URL.Query().Get("before")+request.URL.Query().Get("end"))
	}), false)
	port := upstreamPort(files)
	testHarness := newHarness(test, fmt.Sprintf(`services:
  - name: other
    agents: [b]
    target: https://127.0.0.1:1
    secret: /run/secrets/other
    inject:
      - header: Authorization
        value: "Bearer {secret}"
    methods: [GET]
    paths: [/]
  - name: files
    agents: [a]
    target: https://127.0.0.1:%s
    private_cidrs: [127.0.0.1/32]
    inject: []
    methods: [GET]
    paths: [/]
`, port), harnessOptions{roots: roots})
	value := canary + "-other" // a secret agent "a" has no rule for
	for _, encoded := range []string{value, hex.EncodeToString([]byte(value))} {
		for _, length := range []int{1, len(encoded) / 2, len(encoded) - 1} {
			for _, before := range []string{"", "line\n", strings.Repeat("x", 300)} {
				sizes := func(end string) []int {
					chunkSizes, body := rawChunks(test, testHarness, "/https/127.0.0.1/"+port+"/raw?before="+url.QueryEscape(before)+"&end="+url.QueryEscape(end))
					if body != before+end {
						test.Fatalf("body %q, want %q", body, before+end)
					}
					return chunkSizes
				}
				withStart, without := sizes(encoded[:length]), sizes(strings.Repeat("~", length))
				if !slices.Equal(withStart, without) {
					test.Errorf("%d bytes after %q: chunks of %v when the body ends like a secret, %v otherwise", length, before, withStart, without)
				}
			}
		}
	}
}
