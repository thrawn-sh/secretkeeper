// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// canary is the prefix of every secret value in these tests. After all
// tests, the collected log output must not contain it in any encoding.
var canary = func() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "CANARY" + hex.EncodeToString(b[:])
}()

// allLogs collects the log output of every test in this package.
var allLogs syncBuffer

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// canaryForms returns the canary prefix in the encodings a leak could
// take. Each secret is canary+"-"+name, so the raw prefix, its URL and
// JSON forms all contain canary; base64 and hex of the full values are
// added per secret by checkNoCanary.
func leaks(s string, values []string) []string {
	var found []string
	if strings.Contains(s, canary) {
		found = append(found, "raw")
	}
	for _, v := range values {
		for name, enc := range map[string]string{
			"base64":    base64.StdEncoding.EncodeToString([]byte(v)),
			"base64raw": base64.RawStdEncoding.EncodeToString([]byte(v)),
			"base64url": base64.RawURLEncoding.EncodeToString([]byte(v)),
			"hex":       hex.EncodeToString([]byte(v)),
			"query":     url.QueryEscape(v),
		} {
			if strings.Contains(s, enc) {
				found = append(found, name)
			}
		}
	}
	return found
}

var (
	secretValuesMu sync.Mutex
	secretValues   []string
)

func TestMain(m *testing.M) {
	code := m.Run()
	secretValuesMu.Lock()
	vals := append([]string(nil), secretValues...)
	secretValuesMu.Unlock()
	if l := leaks(allLogs.String(), vals); len(l) > 0 {
		fmt.Fprintf(os.Stderr, "CANARY LEAK in log output: %v\n", l)
		code = 1
	}
	if strings.Count(allLogs.String(), "\n") < 10 {
		fmt.Fprintln(os.Stderr, "canary check saw almost no log output")
		code = 1
	}
	os.Exit(code)
}

type harness struct {
	t      *testing.T
	srv    *Server
	proxy  *httptest.Server
	logs   *syncBuffer
	tokens map[string]string // agent -> token
	cfg    *config.Config
}

type harnessOpts struct {
	roots      *x509.CertPool
	egressCIDR []netip.Prefix
	logOut     io.Writer
}

// newHarness starts a proxy with the given services/egress YAML. Agents
// "a" and "b" exist; "{{token_a}}" etc. are not needed in the YAML.
func newHarness(t *testing.T, yaml string, o harnessOpts) *harness {
	t.Helper()
	h := &harness{t: t, logs: &syncBuffer{}, tokens: map[string]string{}}
	var agents strings.Builder
	agents.WriteString("version: 1\nagents:\n")
	for _, name := range []string{"a", "b"} {
		tok, hash, err := auth.NewToken()
		if err != nil {
			t.Fatal(err)
		}
		h.tokens[name] = tok
		src := ""
		if name == "b" {
			src = ", sources: [192.0.2.1]"
		}
		fmt.Fprintf(&agents, "  %s: {token_sha256: %q%s}\n", name, hash, src)
	}
	opts := config.Options{LoadSecret: func(name, _ string) (*secret.Value, error) {
		v := canary + "-" + name
		secretValuesMu.Lock()
		secretValues = append(secretValues, v)
		secretValuesMu.Unlock()
		return secret.New(name, []byte(v)), nil
	}}
	cfg, err := config.Parse([]byte(agents.String()+yaml), ".", opts)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	h.cfg = cfg
	out := io.MultiWriter(h.logs, &allLogs)
	if o.logOut != nil {
		out = io.MultiWriter(out, o.logOut)
	}
	l := logging.New(out, logging.Options{})
	h.srv = New(l, metrics.New(), Options{RootCAs: o.roots, EgressPrivateCIDRs: o.egressCIDR})
	h.srv.Apply(cfg)
	h.proxy = httptest.NewServer(h.srv)
	t.Cleanup(h.proxy.Close)
	return h
}

// url returns the proxy URL for an upstream test server URL and path.
func (h *harness) url(upstream *httptest.Server, path string) string {
	u, _ := url.Parse(upstream.URL)
	return h.proxy.URL + "/https/" + u.Hostname() + "/" + u.Port() + path
}

// reply is a finished response (the body is read and closed).
type reply struct {
	StatusCode int
	Header     http.Header
}

func (h *harness) do(req *http.Request, agent string) (*reply, string) {
	h.t.Helper()
	if agent != "" {
		req.Header.Set("Proxy-Authorization", "Bearer "+h.tokens[agent])
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		h.t.Fatalf("request: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		h.t.Fatalf("read: %v", err)
	}
	body := string(b)
	secretValuesMu.Lock()
	vals := append([]string(nil), secretValues...)
	secretValuesMu.Unlock()
	var hdr strings.Builder
	_ = res.Header.Write(&hdr)
	if l := leaks(body+hdr.String(), vals); len(l) > 0 {
		h.t.Errorf("CANARY LEAK in response to agent: %v", l)
	}
	return &reply{StatusCode: res.StatusCode, Header: res.Header}, body
}

func (h *harness) get(rawURL, agent string) (*reply, string) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(h.t.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.do(req, agent)
}

// tlsUpstream starts an HTTPS test server and returns it with its roots.
func tlsUpstream(t *testing.T, handler http.Handler, h2 bool) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	s.EnableHTTP2 = h2
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, pool
}

func port(s *httptest.Server) string {
	u, _ := url.Parse(s.URL)
	return u.Port()
}
