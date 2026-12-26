// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// canary is the prefix of every secret value in these tests. After all
// tests, the collected log output must not contain it in any encoding.
var canary = func() string {
	var randomBytes [8]byte
	_, _ = rand.Read(randomBytes[:])
	return "CANARY" + hex.EncodeToString(randomBytes[:])
}()

// allLogs collects the log output of every test in this package.
var allLogs synchronizedBuffer

type synchronizedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (synchronized *synchronizedBuffer) Write(data []byte) (int, error) {
	synchronized.mutex.Lock()
	defer synchronized.mutex.Unlock()
	return synchronized.buffer.Write(data)
}

func (synchronized *synchronizedBuffer) String() string {
	synchronized.mutex.Lock()
	defer synchronized.mutex.Unlock()
	return synchronized.buffer.String()
}

// leaks returns the encodings in which a secret appears in text. Each
// secret is canary+"-"+name, so the raw prefix, its URL and JSON forms
// all contain canary; base64, hex and query forms are checked per value.
func leaks(text string, values []string) []string {
	var found []string
	if strings.Contains(text, canary) {
		found = append(found, "raw")
	}
	for _, value := range values {
		for name, encoded := range map[string]string{
			"base64":    base64.StdEncoding.EncodeToString([]byte(value)),
			"base64raw": base64.RawStdEncoding.EncodeToString([]byte(value)),
			"base64url": base64.RawURLEncoding.EncodeToString([]byte(value)),
			"hex":       hex.EncodeToString([]byte(value)),
			"query":     url.QueryEscape(value),
		} {
			if strings.Contains(text, encoded) {
				found = append(found, name)
			}
		}
	}
	return found
}

var (
	secretValuesMutex sync.Mutex
	secretValues      []string
)

func knownSecretValues() []string {
	secretValuesMutex.Lock()
	defer secretValuesMutex.Unlock()
	return append([]string(nil), secretValues...)
}

func TestMain(testMain *testing.M) {
	exitCode := testMain.Run()
	if found := leaks(allLogs.String(), knownSecretValues()); len(found) > 0 {
		fmt.Fprintf(os.Stderr, "CANARY LEAK in log output: %v\n", found)
		exitCode = 1
	}
	// The whole suite must have produced log lines to search; a run of
	// some tests or of benchmarks alone (-run) has only a part of them.
	wholeSuite := flag.Lookup("test.run").Value.String() == ""
	if wholeSuite && strings.Count(allLogs.String(), "\n") < 10 {
		fmt.Fprintln(os.Stderr, "canary check saw almost no log output")
		exitCode = 1
	}
	os.Exit(exitCode)
}

type harness struct {
	test          *testing.T
	server        *Server
	proxy         *httptest.Server
	logs          *synchronizedBuffer
	tokens        map[string]string // agent -> token
	configuration *config.Config
}

type harnessOptions struct {
	roots              *x509.CertPool
	egressPrivateCIDRs []netip.Prefix
	extraLogOutput     io.Writer
	clientHelloTimeout time.Duration
	tunnelIdleTimeout  time.Duration
	// responseIdleTimeout is how long an upstream may be silent in a body.
	responseIdleTimeout time.Duration
	egressHosts         map[string]netip.Addr
	// logLevels sets the level of single log classes (debug lines).
	logLevels map[logging.Class]slog.Level
}

// newHarness starts a proxy with the given services/egress YAML. Agents
// "a" and "b" exist ("b" only from 192.0.2.1).
func newHarness(test *testing.T, yaml string, options harnessOptions) *harness {
	test.Helper()
	testHarness := &harness{test: test, logs: &synchronizedBuffer{}, tokens: map[string]string{}}
	var agents strings.Builder
	agents.WriteString("version: 1\nagents:\n")
	for _, name := range []string{"a", "b"} {
		token, hash, tokenError := auth.NewToken()
		if tokenError != nil {
			test.Fatal(tokenError)
		}
		testHarness.tokens[name] = token
		sources := ""
		if name == "b" {
			sources = ", sources: [192.0.2.1]"
		}
		// A rate no test reaches by accident; the tests of the rate limit
		// set their own.
		fmt.Fprintf(&agents, "  %s: {token_sha256: %q, max_requests_per_minute: 1000000%s}\n", name, hash, sources)
	}
	configurationOptions := config.Options{LoadSecret: func(name, _ string) (*secret.Value, error) {
		value := canary + "-" + name
		secretValuesMutex.Lock()
		secretValues = append(secretValues, value)
		secretValuesMutex.Unlock()
		return secret.New(name, []byte(value)), nil
	}}
	configuration, parseError := config.Parse([]byte(agents.String()+yaml), ".", configurationOptions)
	if parseError != nil {
		test.Fatalf("config: %v", parseError)
	}
	// Idle times as short as a test needs them; the settings are in
	// seconds.
	if options.tunnelIdleTimeout > 0 {
		configuration.Listen.TunnelIdle = options.tunnelIdleTimeout
	}
	if options.responseIdleTimeout > 0 {
		configuration.Listen.ResponseIdle = options.responseIdleTimeout
	}
	testHarness.configuration = configuration
	output := io.MultiWriter(testHarness.logs, &allLogs)
	if options.extraLogOutput != nil {
		output = io.MultiWriter(output, options.extraLogOutput)
	}
	logger := logging.New(output, logging.Options{Secrets: redact.NewSet(configuration.Secrets), ClassLevels: options.logLevels})
	testHarness.server = New(logger, metrics.New(), configuration, Options{
		RootCAs: options.roots, EgressPrivateCIDRs: options.egressPrivateCIDRs, EgressHosts: options.egressHosts,
		ClientHelloTimeout: options.clientHelloTimeout,
	})
	// The production listener: its connections allow half-close.
	testHarness.proxy = httptest.NewUnstartedServer(testHarness.server)
	testHarness.proxy.Listener = NewLimitListener(testHarness.proxy.Listener, ListenerLimits{Total: 1024})
	testHarness.proxy.Start()
	test.Cleanup(testHarness.proxy.Close)
	return testHarness
}

// proxyURL returns the proxy URL for an upstream test server and path.
// agent returns the loaded agent with the given name, for tests that
// change its limits.
func (testHarness *harness) agent(name string) *config.Agent {
	testHarness.test.Helper()
	for _, agent := range testHarness.configuration.Agents {
		if agent.Name == name {
			return agent
		}
	}
	testHarness.test.Fatalf("no agent %q", name)
	return nil
}

func (testHarness *harness) proxyURL(upstream *httptest.Server, path string) string {
	parsed, _ := url.Parse(upstream.URL)
	return testHarness.proxy.URL + "/https/" + parsed.Hostname() + "/" + parsed.Port() + path
}

// reply is a finished response (the body is read and closed).
type reply struct {
	StatusCode int
	Header     http.Header
}

func (testHarness *harness) send(request *http.Request, agent string) (*reply, string) {
	testHarness.test.Helper()
	if agent != "" {
		request.Header.Set("Proxy-Authorization", "Bearer "+testHarness.tokens[agent])
	}
	response, roundTripError := http.DefaultTransport.RoundTrip(request)
	if roundTripError != nil {
		testHarness.test.Fatalf("request: %v", roundTripError)
	}
	defer func() { _ = response.Body.Close() }()
	bodyBytes, readError := io.ReadAll(response.Body)
	if readError != nil {
		testHarness.test.Fatalf("read: %v", readError)
	}
	body := string(bodyBytes)
	var headerText strings.Builder
	_ = response.Header.Write(&headerText)
	if found := leaks(body+headerText.String(), knownSecretValues()); len(found) > 0 {
		testHarness.test.Errorf("CANARY LEAK in response to agent: %v", found)
	}
	return &reply{StatusCode: response.StatusCode, Header: response.Header}, body
}

func (testHarness *harness) get(rawURL, agent string) (*reply, string) {
	testHarness.test.Helper()
	request, requestError := http.NewRequestWithContext(testHarness.test.Context(), http.MethodGet, rawURL, nil)
	if requestError != nil {
		testHarness.test.Fatal(requestError)
	}
	return testHarness.send(request, agent)
}

// tlsUpstream starts an HTTPS test server and returns it with its roots.
func tlsUpstream(test *testing.T, handler http.Handler, enableHTTP2 bool) (*httptest.Server, *x509.CertPool) {
	test.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = enableHTTP2
	server.StartTLS()
	test.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server, pool
}

func upstreamPort(server *httptest.Server) string {
	parsed, _ := url.Parse(server.URL)
	return parsed.Port()
}
