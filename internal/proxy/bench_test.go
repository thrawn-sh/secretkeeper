// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// benchmarkEvent is one server-sent event of a model answer.
const benchmarkEvent = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"The quick brown fox jumps over the lazy dog and keeps going for a while longer.\"}}\n\n"

// eventsPerStream is the length of the stream the benchmark upstream sends.
const eventsPerStream = 200

// benchmarkUpstream answers /v1/x with a small JSON body and /v1/stream
// with a stream of events, each flushed on its own.
func benchmarkUpstream(benchmark *testing.B) *httptest.Server {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/stream") {
			responseWriter.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := responseWriter.(http.Flusher)
			for range eventsPerStream {
				_, _ = io.WriteString(responseWriter, benchmarkEvent)
				flusher.Flush()
			}
			return
		}
		responseWriter.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(responseWriter, `{"ok":true,"text":"a small JSON response of typical size for an API"}`)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	benchmark.Cleanup(upstream.Close)
	return upstream
}

// benchmarkProxy starts a proxy for count agents, each with a service and
// a secret of its own for the upstream, and returns it with the agents'
// tokens. The limits per agent are out of the way.
func benchmarkProxy(benchmark *testing.B, upstream *httptest.Server, count int) (*httptest.Server, []string) {
	var yaml strings.Builder
	yaml.WriteString("version: 1\nagents:\n")
	tokens := make([]string, count)
	for number := range count {
		token, hash, tokenError := auth.NewToken()
		if tokenError != nil {
			benchmark.Fatal(tokenError)
		}
		tokens[number] = token
		fmt.Fprintf(&yaml, "  a%d: {token_sha256: %q, max_concurrent_requests: 1000, max_requests_per_minute: 1000000}\n", number, hash)
	}
	yaml.WriteString("services:\n")
	for number := range count {
		fmt.Fprintf(&yaml, "  - name: s%d\n    agents: [a%d]\n    target: https://127.0.0.1:%s\n    secret: /x\n    inject: [{header: X-Api-Key, value: \"{secret}\"}]\n    private_cidrs: [127.0.0.1/32]\n    methods: [GET]\n    paths: [/v1/]\n",
			number, number, upstreamPort(upstream))
	}
	configuration, parseError := config.Parse([]byte(yaml.String()), ".", config.Options{LoadSecret: func(name, _ string) (*secret.Value, error) {
		// Shaped like an API key: a common start, then random characters.
		random := make([]byte, 80)
		_, _ = rand.Read(random)
		return secret.New(name, []byte("sk-test-key01-"+base64.RawURLEncoding.EncodeToString(random)[:95])), nil
	}})
	if parseError != nil {
		benchmark.Fatal(parseError)
	}
	roots := upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	logger := logging.New(io.Discard, logging.Options{Secrets: redact.NewSet(configuration.Secrets)})
	proxyServer := httptest.NewServer(New(logger, metrics.New(), configuration, Options{RootCAs: roots}))
	benchmark.Cleanup(proxyServer.Close)
	return proxyServer, tokens
}

// fetch sends one GET and reads the answer to its end.
func fetch(benchmark *testing.B, client *http.Client, targetURL, token string) {
	request, _ := http.NewRequestWithContext(benchmark.Context(), http.MethodGet, targetURL, nil)
	if token != "" {
		request.Header.Set("X-Api-Key", token)
	}
	response, requestError := client.Do(request)
	if requestError != nil {
		benchmark.Error(requestError)
		return
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		benchmark.Errorf("status %d", response.StatusCode)
	}
}

// BenchmarkOverhead compares small requests to a local TLS upstream,
// directly and through the proxy, one after the other on one connection:
//
//	go test -run '^$' -bench Overhead ./internal/proxy/
func BenchmarkOverhead(benchmark *testing.B) {
	upstream := benchmarkUpstream(benchmark)
	proxyServer, tokens := benchmarkProxy(benchmark, upstream, 1)
	roots := upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	benchmark.Run("direct", func(benchmark *testing.B) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}}
		for benchmark.Loop() {
			fetch(benchmark, client, upstream.URL+"/v1/x", "")
		}
	})
	benchmark.Run("proxy", func(benchmark *testing.B) {
		client := &http.Client{Transport: &http.Transport{}}
		for benchmark.Loop() {
			fetch(benchmark, client, proxyServer.URL+"/https/127.0.0.1/"+upstreamPort(upstream)+"/v1/x", tokens[0])
		}
	})
}

// activeAgents is how many agents send requests in BenchmarkManyAgents,
// however many are configured: the traffic and the upstream connections
// are then the same, and only the size of the configuration differs.
const activeAgents = 16

// BenchmarkManyAgents is the cost of a request and of a stream of 200
// events when 16 or 1000 agents are configured, each with its own secret:
// every response is scanned for every secret, and the cost must not grow
// with their number (bench/README.md has the figures). Clients run in
// parallel and take turns through the first 16 agents.
func BenchmarkManyAgents(benchmark *testing.B) {
	upstream := benchmarkUpstream(benchmark)
	for _, count := range []int{activeAgents, 1000} {
		proxyServer, tokens := benchmarkProxy(benchmark, upstream, count)
		client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}}
		for _, path := range []string{"/v1/x", "/v1/stream"} {
			benchmark.Run(fmt.Sprintf("agents=%d/%s", count, strings.TrimPrefix(path, "/v1/")), func(benchmark *testing.B) {
				var turn atomic.Int64
				benchmark.RunParallel(func(parallel *testing.PB) {
					for parallel.Next() {
						token := tokens[int(turn.Add(1))%activeAgents]
						fetch(benchmark, client, proxyServer.URL+"/https/127.0.0.1/"+upstreamPort(upstream)+path, token)
					}
				})
			})
		}
		client.CloseIdleConnections()
	}
}
