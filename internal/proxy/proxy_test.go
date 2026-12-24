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
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// echo records the last request and answers with JSON describing it.
type echo struct {
	mu   sync.Mutex
	last *http.Request
}

func (e *echo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.last = r.Clone(r.Context())
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"path": r.URL.EscapedPath(), "query": r.URL.RawQuery, "proto": r.Proto})
}

func (e *echo) req() *http.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}

func basicService(p string, extra string) string {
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
`, p, extra)
}

func TestHeaderInjection(t *testing.T) {
	e := &echo{}
	up, roots := tlsUpstream(t, e, true)
	h := newHarness(t, basicService(port(up), ""), harnessOpts{roots: roots})

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, h.url(up, "/v1/messages?b=2&a=1"), nil)
	req.Header.Add("X-Api-Key", "client-value-1")
	req.Header.Add("X-Api-Key", "client-value-2")
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("Proxy-Foo", "bar")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Authorization", "Bearer "+h.tokens["a"]) // a second token copy
	res, body := h.do(req, "a")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, body)
	}
	got := e.req()
	if v := got.Header.Values("X-Api-Key"); len(v) != 1 || v[0] != canary+"-up" {
		t.Errorf("X-Api-Key not replaced: %d values", len(v))
	}
	for name, vals := range got.Header {
		for _, v := range vals {
			if strings.Contains(v, "skp_") {
				t.Errorf("agent token sent upstream in %s", name)
			}
		}
		if strings.HasPrefix(name, "Proxy-") || name == "X-Forwarded-For" || name == "Forwarded" {
			t.Errorf("header %s sent upstream", name)
		}
	}
	if got.Host != "127.0.0.1:"+port(up) {
		t.Errorf("Host = %q", got.Host)
	}
	if got.ProtoMajor != 2 {
		t.Errorf("upstream used %s, want HTTP/2", got.Proto)
	}
	var echoed struct{ Query string }
	_ = json.Unmarshal([]byte(body), &echoed)
	if echoed.Query != "b=2&a=1" {
		t.Errorf("query not passed raw: %s", body)
	}
	if res.Header.Get(RequestIDHeader) == "" {
		t.Error("no request id")
	}
	if !strings.Contains(h.logs.String(), `"event":"access.forwarded"`) || !strings.Contains(h.logs.String(), `"query_keys":["a","b"]`) {
		t.Errorf("access line missing: %s", h.logs.String())
	}
}

func TestDenials(t *testing.T) {
	e := &echo{}
	up, roots := tlsUpstream(t, e, false)
	h := newHarness(t, basicService(port(up), ""), harnessOpts{roots: roots})
	base := h.url(up, "")
	tests := []struct {
		name, url, agent string
		token            string
		status           int
		event            string
	}{
		{"no token", base + "/v1/x", "", "", 407, "security.auth_missing"},
		{"bad token", base + "/v1/x", "", "skp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 407, "security.auth_invalid"},
		{"wrong source", base + "/v1/x", "b", "", 407, "security.source_mismatch"},
		{"no rule path", base + "/v2/x", "a", "", 403, "security.no_rule"},
		{"wrong port", h.proxy.URL + "/https/127.0.0.1/1/v1/x", "a", "", 403, "security.no_rule"},
		{"dot segment", base + "/v1/%2e%2e/admin", "a", "", 400, "security.bad_target"},
		{"userinfo", h.proxy.URL + "/https/127.0.0.1@evil.example/443/v1/x", "a", "", 400, "security.bad_target"},
		{"http scheme", h.proxy.URL + "/http/127.0.0.1/" + port(up) + "/v1/x", "a", "", 403, "security.no_rule"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(h.logs.String())
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.url, nil)
			if tt.token != "" {
				req.Header.Set("X-Api-Key", tt.token)
			}
			res, body := h.do(req, tt.agent)
			if res.StatusCode != tt.status {
				t.Fatalf("status %d, want %d: %s", res.StatusCode, tt.status, body)
			}
			logs := h.logs.String()[before:]
			if !strings.Contains(logs, `"event":"`+tt.event+`"`) || !strings.Contains(logs, `"event":"access.denied"`) {
				t.Errorf("missing %s: %s", tt.event, logs)
			}
			if strings.Contains(body, "up") && strings.Contains(body, "rule") {
				t.Errorf("error body reveals rule details: %s", body)
			}
		})
	}
	if e.req() != nil {
		t.Fatal("a denied request reached the upstream")
	}
}

func TestSSRFBlocked(t *testing.T) {
	e := &echo{}
	up, roots := tlsUpstream(t, e, false)
	// no private_cidrs: 127.0.0.1 must not be reachable
	yaml := strings.Replace(basicService(port(up), ""), "    private_cidrs: [127.0.0.1/32]\n", "", 1)
	h := newHarness(t, yaml, harnessOpts{roots: roots})
	res, _ := h.get(h.url(up, "/v1/x"), "a")
	if res.StatusCode != 403 || !strings.Contains(h.logs.String(), "security.ssrf_blocked") {
		t.Fatalf("status %d, logs %s", res.StatusCode, h.logs.String())
	}
	if strings.Count(h.logs.String(), `"class":"access"`) != 1 {
		t.Errorf("want exactly one access line: %s", h.logs.String())
	}
	if e.req() != nil {
		t.Fatal("request reached the upstream")
	}
}

func TestBlocked(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "10.1.2.3": true, "169.254.169.254": true, "100.64.0.1": true, "0.0.0.0": true,
		"::1": true, "fe80::1": true, "fc00::1": true, "::ffff:10.0.0.1": true, "64:ff9b::a00:1": true,
		"2002:a00:1::": true, "224.0.0.1": true, "8.8.8.8": false, "2606:4700::1111": false,
	} {
		if got := Blocked(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Blocked(%s) = %v", addr, got)
		}
	}
}

func TestTLSVerification(t *testing.T) {
	e := &echo{}
	up, _ := tlsUpstream(t, e, false)
	h := newHarness(t, basicService(port(up), ""), harnessOpts{}) // system roots only
	res, _ := h.get(h.url(up, "/v1/x"), "a")
	if res.StatusCode != http.StatusBadGateway || !strings.Contains(h.logs.String(), `"event":"upstream.tls_failed"`) {
		t.Fatalf("status %d: %s", res.StatusCode, h.logs.String())
	}
	if e.req() != nil {
		t.Fatal("request sent despite invalid certificate")
	}
}

func TestResponseRedaction(t *testing.T) {
	secret := canary + "-up"
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo", "key="+secret)
		w.Header().Set("X-"+secret, "1")
		_, _ = io.WriteString(w, `{"key":"`+secret+`","n":1}`)
	})
	mux.HandleFunc("/v1/gzip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "token="+secret)
		_ = zw.Close()
	})
	mux.HandleFunc("/v1/br", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "xx")
	})
	mux.HandleFunc("/v1/binary", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = io.WriteString(w, "PACK-binary-data")
	})
	mux.HandleFunc("/v1/accept", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ae="+r.Header.Get("Accept-Encoding"))
	})
	up, roots := tlsUpstream(t, mux, false)
	h := newHarness(t, basicService(port(up), ""), harnessOpts{roots: roots})

	res, body := h.get(h.url(up, "/v1/json"), "a")
	if body != `{"key":"[REDACTED:up]","n":1}` || res.Header.Get("X-Echo") != "key=[REDACTED:up]" {
		t.Errorf("json: %q, header %q", body, res.Header.Get("X-Echo"))
	}
	for name := range res.Header {
		if strings.Contains(strings.ToLower(name), strings.ToLower(canary)) {
			t.Errorf("header name with secret kept")
		}
	}
	if !strings.Contains(h.logs.String(), `"event":"security.secret_redacted"`) || !strings.Contains(h.logs.String(), `"location":"body"`) {
		t.Errorf("redaction not logged: %s", h.logs.String())
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, h.url(up, "/v1/gzip"), nil)
	req.Header.Set("Accept-Encoding", "gzip")
	res, body = h.do(req, "a")
	if body != "token=[REDACTED:up]" || res.Header.Get("Content-Encoding") != "" {
		t.Errorf("gzip: %q %q", body, res.Header.Get("Content-Encoding"))
	}

	res, _ = h.get(h.url(up, "/v1/br"), "a")
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("unsupported encoding: %d", res.StatusCode)
	}

	if _, body = h.get(h.url(up, "/v1/binary"), "a"); body != "PACK-binary-data" {
		t.Errorf("binary changed: %q", body)
	}
	if _, body = h.get(h.url(up, "/v1/accept"), "a"); body != "ae=identity" {
		t.Errorf("Accept-Encoding: %q", body)
	}
}

func TestSSEStreaming(t *testing.T) {
	gap := 150 * time.Millisecond
	up, roots := tlsUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 3 {
			_, _ = fmt.Fprintf(w, "event: n\ndata: {\"i\":%d}\n\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(gap) // the upstream's pacing, not a wait in the test
		}
	}), false)
	h := newHarness(t, basicService(port(up), ""), harnessOpts{roots: roots})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, h.url(up, "/v1/stream"), nil)
	req.Header.Set("Proxy-Authorization", "Bearer "+h.tokens["a"])
	start := time.Now()
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	br := bufio.NewReader(res.Body)
	for i := range 3 {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\n" {
				break
			}
		}
		// Event i arrives after about i gaps, not at the end of the stream.
		if el := time.Since(start); el > time.Duration(i)*gap+gap/2+100*time.Millisecond {
			t.Errorf("event %d after %v: buffered", i, el)
		}
	}
}

func TestRedirectRewrite(t *testing.T) {
	var upURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/abs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", upURL+"/v1/next?x=1&key=leaked")
		w.Header().Set("Link", `<`+upURL+`/v1/page2>; rel="next", <https://other.example/x>; rel="other"`)
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/v1/rel", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/v1/elsewhere")
		w.WriteHeader(http.StatusMovedPermanently)
	})
	mux.HandleFunc("/v1/foreign", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://other.example/path?key=abc")
		w.WriteHeader(http.StatusFound)
	})
	up, roots := tlsUpstream(t, mux, false)
	upURL = up.URL
	yaml := strings.Replace(basicService(port(up), ""), "      - header: X-Api-Key\n        value: \"{secret}\"\n",
		"      - query: key\n        value: \"{secret}\"\n", 1)
	h := newHarness(t, yaml, harnessOpts{roots: roots})
	base := "/https/127.0.0.1/" + port(up)

	res, _ := h.get(h.proxy.URL+base+"/v1/abs?key=client", "a")
	if loc := res.Header.Get("Location"); loc != base+"/v1/next?x=1" {
		t.Errorf("Location = %q", loc)
	}
	if l := res.Header.Get("Link"); l != `<`+base+`/v1/page2>; rel="next", <https://other.example/x>; rel="other"` {
		t.Errorf("Link = %q", l)
	}
	res, _ = h.get(h.proxy.URL+base+"/v1/rel", "a")
	if loc := res.Header.Get("Location"); loc != base+"/v1/elsewhere" {
		t.Errorf("relative Location = %q", loc)
	}
	res, _ = h.get(h.proxy.URL+base+"/v1/foreign", "a")
	if loc := res.Header.Get("Location"); loc != "https://other.example/path" {
		t.Errorf("foreign Location = %q", loc)
	}
}

func TestQueryAndBasicInjection(t *testing.T) {
	e := &echo{}
	up, roots := tlsUpstream(t, e, false)
	yaml := strings.Replace(basicService(port(up), ""), "      - header: X-Api-Key\n        value: \"{secret}\"\n",
		"      - query: token\n        value: \"{secret}\"\n      - basic: {user: x-access-token, password: \"{secret}\"}\n", 1)
	h := newHarness(t, yaml, harnessOpts{roots: roots})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, h.url(up, "/v1/ws?a=1&TOKEN=mine&token=x&b=2"), nil)
	req.Header.Set("Authorization", "Basic Zm9vOmJhcg==")
	res, _ := h.do(req, "a")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	got := e.req()
	q, _ := url.ParseQuery(got.URL.RawQuery)
	if len(q["token"]) != 1 || q.Get("token") != canary+"-up" || q.Get("TOKEN") != "" || q.Get("a") != "1" || q.Get("b") != "2" {
		t.Errorf("query = %q", got.URL.RawQuery)
	}
	user, pass, ok := got.BasicAuth()
	if !ok || user != "x-access-token" || pass != canary+"-up" || len(got.Header.Values("Authorization")) != 1 {
		t.Errorf("basic auth wrong")
	}
	if strings.Contains(h.logs.String(), "mine") {
		t.Error("query value logged")
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	gotProto := make(chan string, 1)
	up, roots := tlsUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProto <- r.Header.Get("Sec-Websocket-Protocol")
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: v1\r\n\r\n")
		line, _ := brw.ReadString('\n')
		_, _ = io.WriteString(conn, "echo:"+line)
	}), false)
	yaml := strings.Replace(basicService(port(up), ""), "      - header: X-Api-Key\n        value: \"{secret}\"\n",
		"      - ws_subprotocol: \"bearer.{secret}, v1\"\n", 1)
	h := newHarness(t, yaml, harnessOpts{roots: roots})

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(h.proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	path := "/wss/127.0.0.1/" + port(up) + "/v1/socket"
	_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: proxy\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: evil\r\nProxy-Authorization: Bearer %s\r\n\r\n", path, base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")), h.tokens["a"])
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", res.StatusCode)
	}
	if p := <-gotProto; p != "bearer."+canary+"-up, v1" {
		t.Errorf("subprotocol not injected")
	}
	_, _ = io.WriteString(conn, "hello\n")
	line, _ := br.ReadString('\n')
	if line != "echo:hello\n" {
		t.Errorf("tunnel: %q", line)
	}
}

func TestFailClosedLogging(t *testing.T) {
	e := &echo{}
	up, roots := tlsUpstream(t, e, false)
	fw := &failingWriter{}
	h := newHarness(t, basicService(port(up), ""), harnessOpts{roots: roots, logOut: fw})
	fw.setFail(true)
	// A denial whose security line cannot be written answers 503 ...
	res, _ := h.get(h.url(up, "/v2/x"), "a")
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", res.StatusCode)
	}
	// ... and nothing is forwarded while the log is broken.
	res, _ = h.get(h.url(up, "/v1/x"), "a")
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second request: status %d", res.StatusCode)
	}
	if e.req() != nil {
		t.Fatal("forwarded without a working log")
	}
	fw.setFail(false)
	res, _ = h.get(h.url(up, "/v2/x"), "a") // a denial logs successfully again
	if res.StatusCode != 403 {
		t.Fatalf("recovery: %d", res.StatusCode)
	}
	if res, _ = h.get(h.url(up, "/v1/x"), "a"); res.StatusCode != 200 {
		t.Fatalf("after recovery: %d", res.StatusCode)
	}
}

type failingWriter struct {
	mu   sync.Mutex
	fail bool
}

func (f *failingWriter) setFail(v bool) { f.mu.Lock(); f.fail = v; f.mu.Unlock() }

func (f *failingWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestEgressConnect(t *testing.T) {
	up, roots := tlsUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "through the tunnel")
	}), false)
	p := port(up)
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
`, p, p)
	// localhost resolves to a loopback address: only allowed with the
	// test-only private range.
	h := newHarness(t, yaml, harnessOpts{egressCIDR: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	proxyURL, _ := url.Parse(h.proxy.URL)
	proxyURL.User = url.UserPassword("agent", h.tokens["a"])
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
	getReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://127.0.0.1:"+p+"/", nil)
	res, err := client.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	client.CloseIdleConnections()
	if string(b) != "through the tunnel" {
		t.Fatalf("body %q", b)
	}

	connect := func(target string, token string) int {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxyURL.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n\r\n", target, target, token)
		res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if s := connect("svc.example.com:443", h.tokens["a"]); s != 403 {
		t.Errorf("service host: %d", s)
	}
	if s := connect("not-allowed.example.com:443", h.tokens["a"]); s != 403 {
		t.Errorf("not allowed: %d", s)
	}
	if s := connect("127.0.0.1:"+p, ""); s != 407 {
		t.Errorf("no token: %d", s)
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"event":"access.tunneled"`) })

	// Without the test allowance, a private target is refused.
	h2 := newHarness(t, yaml, harnessOpts{})
	conn, _ := (&net.Dialer{}).DialContext(t.Context(), "tcp", strings.TrimPrefix(h2.proxy.URL, "http://"))
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Bearer %s\r\n\r\n", p, h2.tokens["a"])
	res, err = http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
	if err == nil {
		_ = res.Body.Close()
	}
	if err != nil || res.StatusCode != 403 || !strings.Contains(h2.logs.String(), `"reason":"private_target"`) {
		t.Fatalf("private target: %v %v %s", res, err, h2.logs.String())
	}
}

// waitFor polls a condition that becomes true after a goroutine finishes
// (the tunnel's access line is written when both directions close).
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNotReady(t *testing.T) {
	s := New(nil, nil, Options{})
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/https/example.com/443/", nil))
	if rec.Code != http.StatusServiceUnavailable || s.Ready() {
		t.Fatalf("%d", rec.Code)
	}
}
