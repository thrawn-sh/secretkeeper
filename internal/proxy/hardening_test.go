// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"strings"
	"testing"
)

func TestOwnAddressBeforeAllowance(test *testing.T) {
	check := control([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, []netip.Addr{netip.MustParseAddr("10.0.0.5")})
	var ssrfError *SSRFError
	if checkError := check("tcp", "10.0.0.5:9090", nil); !errors.As(checkError, &ssrfError) {
		test.Errorf("own address allowed by private_cidrs: %v", checkError)
	}
	if checkError := check("tcp", "10.0.0.6:443", nil); checkError != nil {
		test.Errorf("allowed address blocked: %v", checkError)
	}
}

func TestTrailersAndInformationalResponses(test *testing.T) {
	secretValue := canary + "-up"
	router := http.NewServeMux()
	router.HandleFunc("/v1/trailer", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "application/octet-stream")
		responseWriter.Header().Set("Trailer", "X-Checksum, "+secretValue)
		_, _ = io.WriteString(responseWriter, "binary")
		responseWriter.(http.Flusher).Flush()
		responseWriter.Header().Set("X-Checksum", "key="+secretValue)
		responseWriter.Header().Set(secretValue, "named after the secret")
		responseWriter.Header().Set(http.TrailerPrefix+"X-Late", secretValue)
	})
	router.HandleFunc("/v1/early-hints", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Link", "</x?key="+secretValue+">; rel=preload")
		responseWriter.WriteHeader(http.StatusEarlyHints)
		responseWriter.Header().Del("Link")
		_, _ = io.WriteString(responseWriter, "done")
	})
	router.HandleFunc("/v1/stacked", func(responseWriter http.ResponseWriter, _ *http.Request) {
		responseWriter.Header().Set("Content-Type", "text/plain")
		responseWriter.Header().Add("Content-Encoding", "gzip")
		responseWriter.Header().Add("Content-Encoding", "br")
		_, _ = io.WriteString(responseWriter, "xx")
	})
	upstream, roots := tlsUpstream(test, router, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})

	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/trailer"), nil)
	request.Header.Set("Proxy-Authorization", "Bearer "+testHarness.tokens["a"])
	response, roundTripError := http.DefaultTransport.RoundTrip(request)
	if roundTripError != nil {
		test.Fatal(roundTripError)
	}
	// Announced names arrive with the header, before the body.
	if _, announced := response.Trailer["X-Checksum"]; !announced || len(response.Trailer) != 1 {
		test.Errorf("announced trailers: %v", response.Trailer)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	var trailerText strings.Builder
	_ = response.Trailer.Write(&trailerText)
	if found := leaks(string(body)+trailerText.String(), knownSecretValues()); len(found) > 0 {
		test.Fatalf("CANARY LEAK in trailers: %v", found)
	}
	if strings.Contains(strings.ToLower(trailerText.String()), strings.ToLower(secretValue)) {
		test.Errorf("trailer named after the secret: %v", response.Trailer)
	}
	if response.Trailer.Get("X-Checksum") != "key=[REDACTED:up]" {
		test.Errorf("trailer: %v", response.Trailer)
	}

	var informational []int
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		informational = append(informational, code)
		return nil
	}}
	request, _ = http.NewRequestWithContext(httptrace.WithClientTrace(test.Context(), trace), http.MethodGet, testHarness.proxyURL(upstream, "/v1/early-hints"), nil)
	hintsReply, hintsBody := testHarness.send(request, "a")
	if hintsReply.StatusCode != http.StatusOK || hintsBody != "done" || len(informational) != 0 || hintsReply.Header.Get(RequestIDHeader) == "" {
		test.Errorf("early hints: status %d %q, 1xx %v, request id %q", hintsReply.StatusCode, hintsBody, informational, hintsReply.Header.Get(RequestIDHeader))
	}

	if stackedReply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/stacked"), "a"); stackedReply.StatusCode != http.StatusBadGateway {
		test.Errorf("stacked encoding: %d", stackedReply.StatusCode)
	}
}

func TestRequestHeaderFilter(test *testing.T) {
	echo := &echoHandler{}
	upstream, roots := tlsUpstream(test, echo, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})

	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/x"), nil)
	request.Header.Set("X-HTTP-Method-Override", "DELETE")
	request.Header.Set("X-Original-URL", "/admin")
	request.Header.Set("X-Copied", "token="+testHarness.tokens["a"])
	if reply, body := testHarness.send(request, "a"); reply.StatusCode != http.StatusOK {
		test.Fatalf("status %d: %s", reply.StatusCode, body)
	}
	received := echo.lastRequest()
	for _, name := range []string{"X-Http-Method-Override", "X-Original-Url", "X-Copied"} {
		if received.Header.Get(name) != "" {
			test.Errorf("%s reached the upstream", name)
		}
	}

	for name, value := range map[string]string{"h2c": "h2c", "two protocols": "websocket, h2c", "another protocol": "TLS/1.3"} {
		test.Run(name, func(test *testing.T) {
			request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/x"), nil)
			request.Header.Set("Connection", "Upgrade")
			request.Header.Set("Upgrade", value)
			if reply, _ := testHarness.send(request, "a"); reply.StatusCode != http.StatusForbidden {
				test.Errorf("status %d", reply.StatusCode)
			}
		})
	}
	if !strings.Contains(testHarness.logs.String(), `"event":"security.upgrade_denied"`) {
		test.Errorf("upgrade denial not logged")
	}
}
