// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/auth"
	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
)

func TestMetricsToken(test *testing.T) {
	token, hash := newMetricsToken(test)
	otherToken, _ := newMetricsToken(test)
	withToken := config.Listen{HasMetricsTokenHash: true}
	copy(withToken.MetricsTokenHash[:], hash)
	testCases := []struct {
		name          string
		listen        config.Listen
		remoteAddress string
		path          string
		authorization string
		wantStatus    int
		wantReason    string
	}{
		{name: "IPv4 loopback without token", listen: config.Listen{}, remoteAddress: "127.0.0.1:40000", path: "/metrics", wantStatus: 200},
		{name: "other loopback address", listen: config.Listen{}, remoteAddress: "127.1.2.3:40000", path: "/metrics", wantStatus: 200},
		{name: "IPv6 loopback", listen: config.Listen{}, remoteAddress: "[::1]:40000", path: "/metrics", wantStatus: 200},
		{name: "IPv4-mapped loopback", listen: config.Listen{}, remoteAddress: "[::ffff:127.0.0.1]:40000", path: "/metrics", wantStatus: 200},
		{name: "remote without configured token", listen: config.Listen{}, remoteAddress: "10.89.1.10:40000", path: "/metrics",
			authorization: "Bearer " + token, wantStatus: 401, wantReason: "no_metrics_token"},
		{name: "remote without token", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/metrics", wantStatus: 401, wantReason: "missing_token"},
		{name: "remote with wrong token", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/metrics",
			authorization: "Bearer " + otherToken, wantStatus: 401, wantReason: "bad_token"},
		{name: "remote with token as Basic", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/metrics",
			authorization: "Basic " + token, wantStatus: 401, wantReason: "bad_token"},
		{name: "remote with garbage", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/metrics",
			authorization: "Bearer x", wantStatus: 401, wantReason: "bad_token"},
		{name: "remote with token", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/metrics",
			authorization: "Bearer " + token, wantStatus: 200},
		{name: "remote with token, lower-case scheme", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/metrics",
			authorization: "bearer " + token, wantStatus: 200},
		{name: "remote healthz stays open", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/healthz", wantStatus: 200},
		{name: "remote readyz stays open", listen: withToken, remoteAddress: "10.89.1.10:40000", path: "/readyz", wantStatus: 200},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			var logs bytes.Buffer
			registry := metrics.New()
			registry.Increment("secretkeeper_denied_total", "reason", "canary")
			handler := healthHandler(logging.New(&logs, logging.Options{}), registry, testCase.listen)
			request := httptest.NewRequestWithContext(test.Context(), http.MethodGet, testCase.path, nil)
			request.RemoteAddr = testCase.remoteAddress
			if testCase.authorization != "" {
				request.Header.Set("Authorization", testCase.authorization)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != testCase.wantStatus {
				test.Fatalf("status %d, want %d", recorder.Code, testCase.wantStatus)
			}
			body := recorder.Body.String()
			if testCase.wantReason == "" {
				if testCase.path == "/metrics" && !strings.Contains(body, "canary") {
					test.Errorf("metrics missing: %q", body)
				}
				return
			}
			if strings.Contains(body, "canary") {
				test.Error("refused request got metrics")
			}
			if recorder.Header().Get("WWW-Authenticate") == "" {
				test.Error("no WWW-Authenticate")
			}
			line := logs.String()
			if !strings.Contains(line, `"event":"security.metrics_denied"`) || !strings.Contains(line, `"reason":"`+testCase.wantReason+`"`) ||
				!strings.Contains(line, `"source":"10.89.1.10"`) {
				test.Errorf("log: %s", line)
			}
			if strings.Contains(line, token) || strings.Contains(line, otherToken) {
				test.Error("token in log")
			}
		})
	}
}

func newMetricsToken(test *testing.T) (string, []byte) {
	test.Helper()
	token, hash, tokenError := auth.NewToken()
	if tokenError != nil {
		test.Fatal(tokenError)
	}
	decoded, decodeError := hex.DecodeString(hash)
	if decodeError != nil {
		test.Fatal(decodeError)
	}
	return token, decoded
}
