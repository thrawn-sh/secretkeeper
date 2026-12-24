// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// BenchmarkOverhead compares small requests to a local TLS upstream,
// directly and through the proxy (both with keep-alive):
//
//	go test -run x -bench Overhead ./internal/proxy/
func BenchmarkOverhead(benchmark *testing.B) {
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(responseWriter, `{"ok":true,"text":"a small JSON response of typical size for an API"}`)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()
	roots := upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	token, hash, _ := auth.NewToken()
	yaml := "version: 1\nagents:\n  a: {token_sha256: \"" + hash + "\"}\n" + basicService(upstreamPort(upstream), "")
	configuration, parseError := config.Parse([]byte(yaml), ".", config.Options{LoadSecret: func(name, _ string) (*secret.Value, error) {
		return secret.New(name, []byte("benchmark-secret-value")), nil
	}})
	if parseError != nil {
		benchmark.Fatal(parseError)
	}
	server := New(logging.New(io.Discard, logging.Options{}), metrics.New(), Options{RootCAs: roots})
	server.Apply(configuration)
	proxyServer := httptest.NewServer(server)
	defer proxyServer.Close()

	run := func(benchmark *testing.B, client *http.Client, targetURL string, withToken bool) {
		for benchmark.Loop() {
			request, _ := http.NewRequestWithContext(benchmark.Context(), http.MethodGet, targetURL, nil)
			if withToken {
				request.Header.Set("Proxy-Authorization", "Bearer "+token)
			}
			response, requestError := client.Do(request)
			if requestError != nil {
				benchmark.Fatal(requestError)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != 200 {
				benchmark.Fatalf("status %d", response.StatusCode)
			}
		}
	}
	benchmark.Run("direct", func(benchmark *testing.B) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}}
		run(benchmark, client, upstream.URL+"/v1/x", false)
	})
	benchmark.Run("proxy", func(benchmark *testing.B) {
		client := &http.Client{Transport: &http.Transport{}}
		run(benchmark, client, proxyServer.URL+"/https/127.0.0.1/"+upstreamPort(upstream)+"/v1/x", true)
	})
}
