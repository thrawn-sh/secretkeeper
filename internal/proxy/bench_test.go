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
func BenchmarkOverhead(b *testing.B) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"text":"a small JSON response of typical size for an API"}`)
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()
	roots := up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	tok, hash, _ := auth.NewToken()
	yaml := "version: 1\nagents:\n  a: {token_sha256: \"" + hash + "\"}\n" + basicService(port(up), "")
	cfg, err := config.Parse([]byte(yaml), ".", config.Options{LoadSecret: func(name, _ string) (*secret.Value, error) {
		return secret.New(name, []byte("benchmark-secret-value")), nil
	}})
	if err != nil {
		b.Fatal(err)
	}
	srv := New(logging.New(io.Discard, logging.Options{}), metrics.New(), Options{RootCAs: roots})
	srv.Apply(cfg)
	px := httptest.NewServer(srv)
	defer px.Close()

	run := func(b *testing.B, client *http.Client, url string, hdr bool) {
		for b.Loop() {
			req, _ := http.NewRequestWithContext(b.Context(), http.MethodGet, url, nil)
			if hdr {
				req.Header.Set("Proxy-Authorization", "Bearer "+tok)
			}
			res, err := client.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			if res.StatusCode != 200 {
				b.Fatalf("status %d", res.StatusCode)
			}
		}
	}
	b.Run("direct", func(b *testing.B) {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}}
		run(b, c, up.URL+"/v1/x", false)
	})
	b.Run("proxy", func(b *testing.B) {
		c := &http.Client{Transport: &http.Transport{}}
		run(b, c, px.URL+"/https/127.0.0.1/"+port(up)+"/v1/x", true)
	})
}
