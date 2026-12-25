// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
)

// metricsText returns the metrics of the harness in the text format.
func (testHarness *harness) metricsText() string {
	var builder strings.Builder
	_, _ = testHarness.server.metrics.WriteTo(&builder)
	return builder.String()
}

// With the security class at debug level, a request that no rule allows
// leaves a line that names every rule of the agent and the check it fails.
func TestDebugRuleTrace(test *testing.T) {
	upstream, roots := tlsUpstream(test, &echoHandler{}, false)
	services := fmt.Sprintf(`services:
  - name: up
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/up
    private_cidrs: [127.0.0.1/32]
    inject: [{header: X-Api-Key, value: "{secret}"}]
    rules:
      - {name: read, methods: [GET], paths: [/v1/]}
      - {name: write, methods: [POST], paths: [/v1/items]}
  - name: elsewhere
    agents: [a]
    target: https://other.example.com:443
    inject: []
    methods: [GET]
    paths: [/]
  - name: foreign
    agents: [b]
    target: https://127.0.0.1:%s
    private_cidrs: [127.0.0.1/32]
    inject: []
    methods: ["*"]
    paths: [/]
`, upstreamPort(upstream), upstreamPort(upstream))
	testHarness := newHarness(test, services, harnessOptions{roots: roots, logLevels: map[logging.Class]slog.Level{logging.Security: slog.LevelDebug}})

	request, _ := http.NewRequestWithContext(test.Context(), http.MethodDelete, testHarness.proxyURL(upstream, "/v1/items"), nil)
	denied, _ := testHarness.send(request, "a")
	if denied.StatusCode != http.StatusForbidden {
		test.Fatalf("status %d", denied.StatusCode)
	}
	requestID := denied.Header.Get(RequestIDHeader)
	traces := testHarness.logLines(`"event":"security.rule_trace"`, requestID)
	if len(traces) != 1 {
		test.Fatalf("trace lines: %v", traces)
	}
	// The rules for the host come first; rules of other agents are not named.
	for _, want := range []string{`"level":"debug"`, `"checked":3`, `"rules":["up/read: method","up/write: method","elsewhere: host"]`, `"agent":"a"`, `"path":"/v1/items"`} {
		if !strings.Contains(traces[0], want) {
			test.Errorf("missing %s in %s", want, traces[0])
		}
	}
	if strings.Contains(traces[0], "foreign") || strings.Contains(traces[0], "omitted") {
		test.Errorf("trace names too much: %s", traces[0])
	}
	if len(testHarness.logLines(`"event":"security.no_rule"`, requestID)) != 1 {
		test.Error("the denial itself is not logged")
	}

	// A path that no rule has.
	if reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v2/items"), "a"); reply.StatusCode != http.StatusForbidden {
		test.Fatalf("status %d", reply.StatusCode)
	}
	if len(testHarness.logLines(`"event":"security.rule_trace"`, `"rules":["up/read: path","up/write: method","elsewhere: host"]`)) != 1 {
		test.Errorf("no trace for the path:\n%s", testHarness.logs.String())
	}

	// Repeated denials are summarized, and so are their traces.
	for range 15 {
		_, _ = testHarness.get(testHarness.proxyURL(upstream, "/v2/items"), "a")
	}
	if count := len(testHarness.logLines(`"event":"security.rule_trace"`, `"path":"/v2/items"`)); count != 10 {
		test.Errorf("%d trace lines for 16 equal denials, want 10", count)
	}

	// An allowed request leaves no trace.
	if reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a"); reply.StatusCode != http.StatusOK {
		test.Fatalf("status %d", reply.StatusCode)
	}
	if len(testHarness.logLines(`"event":"security.rule_trace"`, `"path":"/v1/x"`)) != 0 {
		test.Error("trace for an allowed request")
	}
}

// Without the debug level there is no trace.
func TestNoRuleTraceByDefault(test *testing.T) {
	upstream, roots := tlsUpstream(test, &echoHandler{}, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	if reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v2/x"), "a"); reply.StatusCode != http.StatusForbidden {
		test.Fatalf("status %d", reply.StatusCode)
	}
	if strings.Contains(testHarness.logs.String(), "rule_trace") || strings.Contains(testHarness.logs.String(), `"level":"debug"`) {
		test.Errorf("debug lines at the default level:\n%s", testHarness.logs.String())
	}
}

// The trace of a denial names at most maximumTracedRules rules and says
// how many it left out.
func TestRuleTraceIsBounded(test *testing.T) {
	var services strings.Builder
	services.WriteString("services:\n")
	for number := range maximumTracedRules + 5 {
		fmt.Fprintf(&services, "  - {name: s%d, agents: [a], target: \"https://h%d.example.com:443\", inject: [], methods: [GET], paths: [/]}\n", number, number)
	}
	testHarness := newHarness(test, services.String(), harnessOptions{logLevels: map[logging.Class]slog.Level{logging.Security: slog.LevelDebug}})
	// The rules grant GET only.
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodPost, testHarness.proxy.URL+"/https/h3.example.com/443/x", nil)
	if reply, _ := testHarness.send(request, "a"); reply.StatusCode != http.StatusForbidden {
		test.Fatalf("status %d", reply.StatusCode)
	}
	traces := testHarness.logLines(`"event":"security.rule_trace"`)
	if len(traces) != 1 {
		test.Fatalf("trace lines: %v", traces)
	}
	for _, want := range []string{fmt.Sprintf(`"checked":%d`, maximumTracedRules+5), `"rules":["s3: method","s0: host",`, `"omitted":5`} {
		if !strings.Contains(traces[0], want) {
			test.Errorf("missing %s in %s", want, traces[0])
		}
	}
	if count := strings.Count(traces[0], ": host"); count != maximumTracedRules-1 {
		test.Errorf("%d rules for other hosts named, want %d", count, maximumTracedRules-1)
	}
}

// With the upstream class at debug level, every forwarded request says how
// it got its connection; the metrics count connections and durations at any
// level.
func TestDebugConnectionAndMetrics(test *testing.T) {
	upstream, roots := tlsUpstream(test, &echoHandler{}, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots, logLevels: map[logging.Class]slog.Level{logging.Upstream: slog.LevelDebug}})

	first, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	second, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	if first.StatusCode != http.StatusOK || second.StatusCode != http.StatusOK {
		test.Fatalf("status %d %d", first.StatusCode, second.StatusCode)
	}
	opened := testHarness.logLines(`"event":"upstream.connection"`, first.Header.Get(RequestIDHeader))
	reused := testHarness.logLines(`"event":"upstream.connection"`, second.Header.Get(RequestIDHeader))
	if len(opened) != 1 || len(reused) != 1 {
		test.Fatalf("connection lines: %v %v", opened, reused)
	}
	for _, want := range []string{`"level":"debug"`, `"class":"upstream"`, `"reused":false`, `"connect_ms":`, `"tls_ms":`, `"protocol":"HTTP/1.1"`, `"rule":"up"`} {
		if !strings.Contains(opened[0], want) {
			test.Errorf("missing %s in %s", want, opened[0])
		}
	}
	// An address needs no name lookup.
	if strings.Contains(opened[0], "dns_ms") || strings.Contains(opened[0], "idle_ms") {
		test.Errorf("unexpected fields in %s", opened[0])
	}
	for _, want := range []string{`"reused":true`, `"idle_ms":`, `"protocol":"HTTP/1.1"`} {
		if !strings.Contains(reused[0], want) {
			test.Errorf("missing %s in %s", want, reused[0])
		}
	}
	if strings.Contains(reused[0], "tls_ms") {
		test.Errorf("handshake time for a reused connection: %s", reused[0])
	}

	metricsText := testHarness.metricsText()
	for _, want := range []string{
		"secretkeeper_upstream_connections_opened_total 1\n",
		"secretkeeper_upstream_connections 1\n", // idle in the pool
		"secretkeeper_request_duration_seconds_count 2\n",
		"secretkeeper_upstream_duration_seconds_count 2\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"+Inf\"} 2\n",
	} {
		if !strings.Contains(metricsText, want) {
			test.Errorf("missing %q in\n%s", want, metricsText)
		}
	}

	// The connection leaves the count when it is closed.
	testHarness.server.state.rules[testHarness.configuration.Rules[0]].transport.CloseIdleConnections()
	if metricsText = testHarness.metricsText(); !strings.Contains(metricsText, "secretkeeper_upstream_connections 0\n") {
		test.Errorf("closed connection still counted:\n%s", metricsText)
	}
}

// A request whose upstream cannot be reached says so in its line and is
// not counted as an upstream duration.
func TestDebugConnectionFailed(test *testing.T) {
	listener, listenError := (&net.ListenConfig{}).Listen(test.Context(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close() // nothing listens there any more
	testHarness := newHarness(test, basicService(port, ""), harnessOptions{logLevels: map[logging.Class]slog.Level{logging.Upstream: slog.LevelDebug}})
	reply, _ := testHarness.get(testHarness.proxy.URL+"/https/127.0.0.1/"+port+"/v1/x", "a")
	if reply.StatusCode != http.StatusBadGateway {
		test.Fatalf("status %d", reply.StatusCode)
	}
	lines := testHarness.logLines(`"event":"upstream.connection"`, reply.Header.Get(RequestIDHeader))
	if len(lines) != 1 || !strings.Contains(lines[0], `"connected":false`) || strings.Contains(lines[0], "protocol") {
		test.Errorf("connection lines: %v", lines)
	}
	metricsText := testHarness.metricsText()
	for _, want := range []string{"secretkeeper_upstream_duration_seconds_count 0\n", "secretkeeper_request_duration_seconds_count 1\n", "secretkeeper_upstream_connections 0\n"} {
		if !strings.Contains(metricsText, want) {
			test.Errorf("missing %q in\n%s", want, metricsText)
		}
	}
	if strings.Contains(metricsText, "secretkeeper_upstream_connections_opened_total 1") {
		test.Error("a failed dial counted as an opened connection")
	}
}

// Cookies that a rule with a secret keeps back are counted in a debug line.
func TestDebugCookieDropped(test *testing.T) {
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Add("Set-Cookie", "session=one; Path=/")
		responseWriter.Header().Add("Set-Cookie", "other=two; Path=/")
		_, _ = responseWriter.Write([]byte("ok"))
	}), false)
	for _, debug := range []bool{true, false} {
		options := harnessOptions{roots: roots}
		if debug {
			options.logLevels = map[logging.Class]slog.Level{logging.Security: slog.LevelDebug}
		}
		testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), options)
		reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
		if reply.StatusCode != http.StatusOK || len(reply.Header.Values("Set-Cookie")) != 0 {
			test.Fatalf("debug %v: status %d, cookies %v", debug, reply.StatusCode, reply.Header.Values("Set-Cookie"))
		}
		lines := testHarness.logLines(`"event":"security.cookie_dropped"`)
		switch {
		case debug && (len(lines) != 1 || !strings.Contains(lines[0], `"count":2`) || !strings.Contains(lines[0], `"level":"debug"`) || strings.Contains(lines[0], "session")):
			test.Errorf("debug line: %v", lines)
		case !debug && len(lines) != 0:
			test.Errorf("line without debug level: %v", lines)
		}
	}
}
