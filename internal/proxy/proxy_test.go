// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bufio"
	"compress/gzip"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// echoHandler records the last request and answers with JSON describing it.
type echoHandler struct {
	mutex sync.Mutex
	last  *http.Request
}

func (handler *echoHandler) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	handler.mutex.Lock()
	handler.last = request.Clone(request.Context())
	handler.mutex.Unlock()
	responseWriter.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(responseWriter).Encode(map[string]any{
		"path": request.URL.EscapedPath(), "query": request.URL.RawQuery, "proto": request.Proto,
	})
}

func (handler *echoHandler) lastRequest() *http.Request {
	handler.mutex.Lock()
	defer handler.mutex.Unlock()
	return handler.last
}

func basicService(port string, extra string) string {
	return fmt.Sprintf(`services:
  - name: up
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/up
    private_cidrs: [127.0.0.1/32]
    inject:
      - header: X-Api-Key
        value: "{secret}"
%s
    methods: [GET, POST]
    paths: [/v1/]
`, port, extra)
}

func TestHeaderInjection(test *testing.T) {
	echo := &echoHandler{}
	upstream, roots := tlsUpstream(test, echo, true)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})

	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/messages?b=2&a=1"), nil)
	request.Header.Add("X-Api-Key", "client-value-1")
	request.Header.Add("X-Api-Key", "client-value-2")
	request.Header.Set("Proxy-Connection", "keep-alive")
	request.Header.Set("Proxy-Foo", "bar")
	request.Header.Set("X-Forwarded-For", "1.2.3.4")
	request.Header.Set("Authorization", "Bearer "+testHarness.tokens["a"]) // a second token copy
	response, body := testHarness.send(request, "a")
	if response.StatusCode != http.StatusOK {
		test.Fatalf("status %d: %s", response.StatusCode, body)
	}
	received := echo.lastRequest()
	if values := received.Header.Values("X-Api-Key"); len(values) != 1 || values[0] != canary+"-up" {
		test.Errorf("X-Api-Key not replaced: %d values", len(values))
	}
	for name, values := range received.Header {
		for _, value := range values {
			if strings.Contains(value, "skp_") {
				test.Errorf("agent token sent upstream in %s", name)
			}
		}
		if strings.HasPrefix(name, "Proxy-") || name == "X-Forwarded-For" || name == "Forwarded" {
			test.Errorf("header %s sent upstream", name)
		}
	}
	if received.Host != "127.0.0.1:"+upstreamPort(upstream) {
		test.Errorf("Host = %q", received.Host)
	}
	if received.ProtoMajor != 2 {
		test.Errorf("upstream used %s, want HTTP/2", received.Proto)
	}
	var echoed struct{ Query string }
	_ = json.Unmarshal([]byte(body), &echoed)
	if echoed.Query != "b=2&a=1" {
		test.Errorf("query not passed raw: %s", body)
	}
	if response.Header.Get(RequestIDHeader) == "" {
		test.Error("no request id")
	}
	if !strings.Contains(testHarness.logs.String(), `"event":"access.forwarded"`) || !strings.Contains(testHarness.logs.String(), `"query_keys":["a","b"]`) {
		test.Errorf("access line missing: %s", testHarness.logs.String())
	}
}

func TestDenials(test *testing.T) {
	echo := &echoHandler{}
	upstream, roots := tlsUpstream(test, echo, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	base := testHarness.proxyURL(upstream, "")
	testCases := []struct {
		name, url, agent string
		token            string
		status           int
		event            string
	}{
		{"no token", base + "/v1/x", "", "", 407, "security.auth_missing"},
		{"bad token", base + "/v1/x", "", "skp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 407, "security.auth_invalid"},
		{"wrong source", base + "/v1/x", "b", "", 407, "security.source_mismatch"},
		{"no rule path", base + "/v2/x", "a", "", 403, "security.no_rule"},
		{"wrong port", testHarness.proxy.URL + "/https/127.0.0.1/1/v1/x", "a", "", 403, "security.no_rule"},
		{"dot segment", base + "/v1/%2e%2e/admin", "a", "", 400, "security.bad_target"},
		{"userinfo", testHarness.proxy.URL + "/https/127.0.0.1@evil.example/443/v1/x", "a", "", 400, "security.bad_target"},
		{"http scheme", testHarness.proxy.URL + "/http/127.0.0.1/" + upstreamPort(upstream) + "/v1/x", "a", "", 403, "security.no_rule"},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			before := len(testHarness.logs.String())
			request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testCase.url, nil)
			if testCase.token != "" {
				request.Header.Set("X-Api-Key", testCase.token)
			}
			response, body := testHarness.send(request, testCase.agent)
			if response.StatusCode != testCase.status {
				test.Fatalf("status %d, want %d: %s", response.StatusCode, testCase.status, body)
			}
			logs := testHarness.logs.String()[before:]
			if !strings.Contains(logs, `"event":"`+testCase.event+`"`) || !strings.Contains(logs, `"event":"access.denied"`) {
				test.Errorf("missing %s: %s", testCase.event, logs)
			}
			if strings.Contains(body, "up") && strings.Contains(body, "rule") {
				test.Errorf("error body reveals rule details: %s", body)
			}
		})
	}
	if echo.lastRequest() != nil {
		test.Fatal("a denied request reached the upstream")
	}
}

func TestSSRFBlocked(test *testing.T) {
	echo := &echoHandler{}
	upstream, roots := tlsUpstream(test, echo, false)
	// no private_cidrs: 127.0.0.1 must not be reachable
	yaml := strings.Replace(basicService(upstreamPort(upstream), ""), "    private_cidrs: [127.0.0.1/32]\n", "", 1)
	testHarness := newHarness(test, yaml, harnessOptions{roots: roots})
	response, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	if response.StatusCode != 403 || !strings.Contains(testHarness.logs.String(), "security.ssrf_blocked") {
		test.Fatalf("status %d, logs %s", response.StatusCode, testHarness.logs.String())
	}
	if strings.Count(testHarness.logs.String(), `"class":"access"`) != 1 {
		test.Errorf("want exactly one access line: %s", testHarness.logs.String())
	}
	if echo.lastRequest() != nil {
		test.Fatal("request reached the upstream")
	}
}

func TestBlocked(test *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1": true, "10.1.2.3": true, "169.254.169.254": true, "100.64.0.1": true, "0.0.0.0": true,
		"::1": true, "fe80::1": true, "fc00::1": true, "::ffff:10.0.0.1": true, "64:ff9b::a00:1": true,
		"2002:a00:1::": true, "::a00:1": true, "224.0.0.1": true, "8.8.8.8": false, "2606:4700::1111": false,
	} {
		if blocked := Blocked(netip.MustParseAddr(address)); blocked != want {
			test.Errorf("Blocked(%s) = %v", address, blocked)
		}
	}
}

func TestTLSVerification(test *testing.T) {
	echo := &echoHandler{}
	upstream, _ := tlsUpstream(test, echo, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{}) // system roots only
	response, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	if response.StatusCode != http.StatusBadGateway || !strings.Contains(testHarness.logs.String(), `"event":"upstream.tls_failed"`) {
		test.Fatalf("status %d: %s", response.StatusCode, testHarness.logs.String())
	}
	if echo.lastRequest() != nil {
		test.Fatal("request sent despite invalid certificate")
	}
}

func TestResponseRedaction(test *testing.T) {
	secretValue := canary + "-up"
	router := http.NewServeMux()
	router.HandleFunc("/v1/json", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/json")
		responseWriter.Header().Set("X-Echo", "key="+secretValue)
		responseWriter.Header().Set("X-"+secretValue, "1")
		_, _ = io.WriteString(responseWriter, `{"key":"`+secretValue+`","n":1}`)
	})
	router.HandleFunc("/v1/gzip", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/plain")
		responseWriter.Header().Set("Content-Encoding", "gzip")
		gzipWriter := gzip.NewWriter(responseWriter)
		_, _ = io.WriteString(gzipWriter, "token="+secretValue)
		_ = gzipWriter.Close()
	})
	router.HandleFunc("/v1/br", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/plain")
		responseWriter.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(responseWriter, "xx")
	})
	router.HandleFunc("/v1/binary", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = io.WriteString(responseWriter, "PACK-binary-data")
	})
	router.HandleFunc("/v1/accept", func(responseWriter http.ResponseWriter, request *http.Request) {
		_, _ = io.WriteString(responseWriter, "ae="+request.Header.Get("Accept-Encoding"))
	})
	upstream, roots := tlsUpstream(test, router, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})

	response, body := testHarness.get(testHarness.proxyURL(upstream, "/v1/json"), "a")
	if body != `{"key":"[REDACTED:up]","n":1}` || response.Header.Get("X-Echo") != "key=[REDACTED:up]" {
		test.Errorf("json: %q, header %q", body, response.Header.Get("X-Echo"))
	}
	for name := range response.Header {
		if strings.Contains(strings.ToLower(name), strings.ToLower(canary)) {
			test.Errorf("header name with secret kept")
		}
	}
	if !strings.Contains(testHarness.logs.String(), `"event":"security.secret_redacted"`) || !strings.Contains(testHarness.logs.String(), `"location":"body"`) {
		test.Errorf("redaction not logged: %s", testHarness.logs.String())
	}

	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/gzip"), nil)
	request.Header.Set("Accept-Encoding", "gzip")
	response, body = testHarness.send(request, "a")
	if body != "token=[REDACTED:up]" || response.Header.Get("Content-Encoding") != "" {
		test.Errorf("gzip: %q %q", body, response.Header.Get("Content-Encoding"))
	}

	response, _ = testHarness.get(testHarness.proxyURL(upstream, "/v1/br"), "a")
	if response.StatusCode != http.StatusBadGateway {
		test.Errorf("unsupported encoding: %d", response.StatusCode)
	}

	if _, body = testHarness.get(testHarness.proxyURL(upstream, "/v1/binary"), "a"); body != "PACK-binary-data" {
		test.Errorf("binary changed: %q", body)
	}
	if _, body = testHarness.get(testHarness.proxyURL(upstream, "/v1/accept"), "a"); body != "ae=gzip" {
		test.Errorf("Accept-Encoding: %q", body)
	}
}

func TestSSEStreaming(test *testing.T) {
	gap := 150 * time.Millisecond
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/event-stream")
		for index := range 3 {
			_, _ = fmt.Fprintf(responseWriter, "event: n\ndata: {\"i\":%d}\n\n", index)
			responseWriter.(http.Flusher).Flush()
			time.Sleep(gap) // the upstream's pacing, not a wait in the test
		}
	}), false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/stream"), nil)
	request.Header.Set("Proxy-Authorization", "Bearer "+testHarness.tokens["a"])
	start := time.Now()
	response, roundTripError := http.DefaultTransport.RoundTrip(request)
	if roundTripError != nil {
		test.Fatal(roundTripError)
	}
	defer func() { _ = response.Body.Close() }()
	bodyReader := bufio.NewReader(response.Body)
	for index := range 3 {
		for {
			line, readError := bodyReader.ReadString('\n')
			if readError != nil {
				test.Fatal(readError)
			}
			if line == "\n" {
				break
			}
		}
		// Event index arrives after about index gaps, not at the end of the stream.
		if elapsed := time.Since(start); elapsed > time.Duration(index)*gap+gap/2+100*time.Millisecond {
			test.Errorf("event %d after %v: buffered", index, elapsed)
		}
	}
}

func TestRedirectRewrite(test *testing.T) {
	var upstreamURL string
	router := http.NewServeMux()
	router.HandleFunc("/v1/abs", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Location", upstreamURL+"/v1/next?x=1&key=leaked")
		responseWriter.Header().Set("Link", `<`+upstreamURL+`/v1/page2>; rel="next", <https://other.example/x>; rel="other"`)
		responseWriter.WriteHeader(http.StatusFound)
	})
	router.HandleFunc("/v1/rel", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Location", "/v1/elsewhere")
		responseWriter.WriteHeader(http.StatusMovedPermanently)
	})
	router.HandleFunc("/v1/foreign", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Location", "https://other.example/path?key=abc")
		responseWriter.WriteHeader(http.StatusFound)
	})
	upstream, roots := tlsUpstream(test, router, false)
	upstreamURL = upstream.URL
	yaml := strings.Replace(basicService(upstreamPort(upstream), ""), "      - header: X-Api-Key\n        value: \"{secret}\"\n",
		"      - query: key\n        value: \"{secret}\"\n", 1)
	testHarness := newHarness(test, yaml, harnessOptions{roots: roots})
	base := "/https/127.0.0.1/" + upstreamPort(upstream)

	response, _ := testHarness.get(testHarness.proxy.URL+base+"/v1/abs?key=client", "a")
	if location := response.Header.Get("Location"); location != base+"/v1/next?x=1" {
		test.Errorf("Location = %q", location)
	}
	if link := response.Header.Get("Link"); link != `<`+base+`/v1/page2>; rel="next", <https://other.example/x>; rel="other"` {
		test.Errorf("Link = %q", link)
	}
	response, _ = testHarness.get(testHarness.proxy.URL+base+"/v1/rel", "a")
	if location := response.Header.Get("Location"); location != base+"/v1/elsewhere" {
		test.Errorf("relative Location = %q", location)
	}
	response, _ = testHarness.get(testHarness.proxy.URL+base+"/v1/foreign", "a")
	if location := response.Header.Get("Location"); location != "https://other.example/path" {
		test.Errorf("foreign Location = %q", location)
	}
}

func TestQueryAndBasicInjection(test *testing.T) {
	echo := &echoHandler{}
	upstream, roots := tlsUpstream(test, echo, false)
	yaml := strings.Replace(basicService(upstreamPort(upstream), ""), "      - header: X-Api-Key\n        value: \"{secret}\"\n",
		"      - query: token\n        value: \"{secret}\"\n      - basic: {user: x-access-token, password: \"{secret}\"}\n", 1)
	testHarness := newHarness(test, yaml, harnessOptions{roots: roots})
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/ws?a=1&TOKEN=mine&token=x&b=2"), nil)
	request.Header.Set("Authorization", "Basic Zm9vOmJhcg==")
	response, _ := testHarness.send(request, "a")
	if response.StatusCode != 200 {
		test.Fatalf("status %d", response.StatusCode)
	}
	received := echo.lastRequest()
	query, _ := url.ParseQuery(received.URL.RawQuery)
	if len(query["token"]) != 1 || query.Get("token") != canary+"-up" || query.Get("TOKEN") != "" || query.Get("a") != "1" || query.Get("b") != "2" {
		test.Errorf("query = %q", received.URL.RawQuery)
	}
	// A copy behind ";" goes as well: some upstreams split there.
	testHarness.get(testHarness.proxyURL(upstream, "/v1/ws?a=1;token=mine;c=3&b=2;Token=mine"), "a")
	if got := echo.lastRequest().URL.RawQuery; got != "a=1;c=3&b=2&token="+canary+"-up" {
		test.Errorf("query with \";\" = %q", got)
	}
	user, password, present := received.BasicAuth()
	if !present || user != "x-access-token" || password != canary+"-up" || len(received.Header.Values("Authorization")) != 1 {
		test.Errorf("basic auth wrong")
	}
	if strings.Contains(testHarness.logs.String(), "mine") {
		test.Error("query value logged")
	}
}

func TestWebSocketUpgrade(test *testing.T) {
	receivedProtocol := make(chan string, 1)
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		receivedProtocol <- request.Header.Get("Sec-Websocket-Protocol")
		connection, bufferedConnection, hijackError := http.NewResponseController(responseWriter).Hijack()
		if hijackError != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: v1\r\n\r\n")
		line, _ := bufferedConnection.ReadString('\n')
		_, _ = io.WriteString(connection, "echo:"+line)
	}), false)
	yaml := strings.Replace(basicService(upstreamPort(upstream), "    websocket: true"), "      - header: X-Api-Key\n        value: \"{secret}\"\n",
		"      - ws_subprotocol: \"bearer.{secret}, v1\"\n", 1)
	testHarness := newHarness(test, yaml, harnessOptions{roots: roots})

	connection, dialError := (&net.Dialer{}).DialContext(test.Context(), "tcp", strings.TrimPrefix(testHarness.proxy.URL, "http://"))
	if dialError != nil {
		test.Fatal(dialError)
	}
	defer func() { _ = connection.Close() }()
	path := "/wss/127.0.0.1/" + upstreamPort(upstream) + "/v1/socket"
	_, _ = fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: proxy\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: evil\r\nProxy-Authorization: Bearer %s\r\n\r\n", path, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), testHarness.tokens["a"])
	connectionReader := bufio.NewReader(connection)
	response, readError := http.ReadResponse(connectionReader, nil)
	if readError != nil {
		test.Fatal(readError)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusSwitchingProtocols {
		test.Fatalf("status %d", response.StatusCode)
	}
	if protocol := <-receivedProtocol; protocol != "bearer."+canary+"-up, v1" {
		test.Errorf("subprotocol not injected")
	}
	_, _ = io.WriteString(connection, "hello\n")
	line, _ := connectionReader.ReadString('\n')
	if line != "echo:hello\n" {
		test.Errorf("tunnel: %q", line)
	}
	if ids := response.Header.Values(RequestIDHeader); len(ids) != 1 {
		test.Errorf("request ids: %q", ids)
	}
	// The access line reports the 101 and the bytes of the upgraded connection.
	_ = connection.Close()
	waitFor(test, func() bool { return strings.Contains(testHarness.logs.String(), `"event":"access.forwarded"`) })
	logs := testHarness.logs.String()
	if !strings.Contains(logs, `"status":101`) || !strings.Contains(logs, `"bytes_in":6`) || !strings.Contains(logs, `"bytes_out":11`) {
		test.Errorf("access line: %s", logs)
	}
}

func TestFailClosedLogging(test *testing.T) {
	echo := &echoHandler{}
	upstream, roots := tlsUpstream(test, echo, false)
	brokenLog := &failingWriter{}
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots, extraLogOutput: brokenLog})
	brokenLog.setFail(true)
	// A denial whose security line cannot be written answers 503 ...
	response, _ := testHarness.get(testHarness.proxyURL(upstream, "/v2/x"), "a")
	if response.StatusCode != http.StatusServiceUnavailable {
		test.Fatalf("status %d", response.StatusCode)
	}
	// ... and nothing is forwarded while the log is broken.
	response, _ = testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	if response.StatusCode != http.StatusServiceUnavailable {
		test.Fatalf("second request: status %d", response.StatusCode)
	}
	if echo.lastRequest() != nil {
		test.Fatal("forwarded without a working log")
	}
	brokenLog.setFail(false)
	response, _ = testHarness.get(testHarness.proxyURL(upstream, "/v2/x"), "a") // a denial logs successfully again
	if response.StatusCode != 403 {
		test.Fatalf("recovery: %d", response.StatusCode)
	}
	if response, _ = testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a"); response.StatusCode != 200 {
		test.Fatalf("after recovery: %d", response.StatusCode)
	}
}

type failingWriter struct {
	mutex sync.Mutex
	fail  bool
}

func (writer *failingWriter) setFail(fail bool) {
	writer.mutex.Lock()
	writer.fail = fail
	writer.mutex.Unlock()
}

func (writer *failingWriter) Write(data []byte) (int, error) {
	writer.mutex.Lock()
	defer writer.mutex.Unlock()
	if writer.fail {
		return 0, errors.New("disk full")
	}
	return len(data), nil
}

func TestEgressConnect(test *testing.T) {
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(responseWriter, "through the tunnel")
	}), false)
	port := upstreamPort(upstream)
	yaml := fmt.Sprintf(`egress:
  default: deny
  allow: ["localhost:%s", "127.0.0.1:%s"]
services:
  - name: svc
    agents: [a]
    target: https://svc.example.com:443
    inject: []
    methods: [GET]
    paths: [/]
`, port, port)
	// localhost is loopback: only allowed with the test-only private range.
	testHarness := newHarness(test, yaml, harnessOptions{egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, egressHosts: testHostAddresses})
	proxyAddress, _ := url.Parse(testHarness.proxy.URL)
	proxyAddress.User = url.UserPassword("agent", testHarness.tokens["a"])
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyAddress),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	getRequest, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, "https://127.0.0.1:"+port+"/", nil)
	response, requestError := client.Do(getRequest)
	if requestError != nil {
		test.Fatal(requestError)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	client.CloseIdleConnections()
	if string(body) != "through the tunnel" {
		test.Fatalf("body %q", body)
	}

	connect := func(connectTarget string, token string) int {
		connection, dialError := (&net.Dialer{}).DialContext(test.Context(), "tcp", proxyAddress.Host)
		if dialError != nil {
			test.Fatal(dialError)
		}
		defer func() { _ = connection.Close() }()
		_, _ = fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n\r\n", connectTarget, connectTarget, token)
		connectResponse, readError := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: "CONNECT"})
		if readError != nil {
			test.Fatal(readError)
		}
		_ = connectResponse.Body.Close()
		return connectResponse.StatusCode
	}
	if status := connect("svc.example.com:443", testHarness.tokens["a"]); status != 403 {
		test.Errorf("service host: %d", status)
	}
	if status := connect("not-allowed.example.com:443", testHarness.tokens["a"]); status != 403 {
		test.Errorf("not allowed: %d", status)
	}
	if status := connect("127.0.0.1:"+port, ""); status != 407 {
		test.Errorf("no token: %d", status)
	}
	waitFor(test, func() bool { return strings.Contains(testHarness.logs.String(), `"event":"access.tunneled"`) })

	// Without the test allowance, a private target is refused.
	strictHarness := newHarness(test, yaml, harnessOptions{})
	connection, _ := (&net.Dialer{}).DialContext(test.Context(), "tcp", strings.TrimPrefix(strictHarness.proxy.URL, "http://"))
	defer func() { _ = connection.Close() }()
	_, _ = fmt.Fprintf(connection, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Bearer %s\r\n\r\n", port, strictHarness.tokens["a"])
	response, readError := http.ReadResponse(bufio.NewReader(connection), &http.Request{Method: "CONNECT"})
	if readError == nil {
		_ = response.Body.Close()
	}
	if readError != nil || response.StatusCode != 403 || !strings.Contains(strictHarness.logs.String(), `"reason":"private_target"`) {
		test.Fatalf("private target: %v %v %s", response, readError, strictHarness.logs.String())
	}
}

// waitFor polls a condition that a finishing goroutine makes true.
func waitFor(test *testing.T, condition func() bool) {
	test.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			test.Fatal("condition not reached")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
