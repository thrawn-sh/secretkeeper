// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrencyLimitPerAgent(test *testing.T) {
	started := make(chan struct{})
	finish := make(chan struct{})
	router := http.NewServeMux()
	router.HandleFunc("/v1/slow", func(responseWriter http.ResponseWriter, _ *http.Request) {
		close(started)
		<-finish
		_, _ = io.WriteString(responseWriter, "slow")
	})
	router.HandleFunc("/v1/fast", func(responseWriter http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(responseWriter, "fast")
	})
	upstream, roots := tlsUpstream(test, router, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	testHarness.configuration.Agent("a").MaxConcurrentRequests = 1

	slowDone := make(chan string)
	go func() {
		request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/v1/slow"), nil)
		request.Header.Set("Proxy-Authorization", "Bearer "+testHarness.tokens["a"])
		response, roundTripError := http.DefaultTransport.RoundTrip(request)
		if roundTripError != nil {
			slowDone <- roundTripError.Error()
			return
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		slowDone <- string(body)
	}()
	<-started

	reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/fast"), "a")
	if reply.StatusCode != http.StatusTooManyRequests {
		test.Errorf("second request while one is open: status %d", reply.StatusCode)
	}
	// Clients that honour Retry-After back off instead of retrying at once.
	if retryAfter := reply.Header.Get("Retry-After"); retryAfter != "1" {
		test.Errorf("Retry-After %q, want 1", retryAfter)
	}
	if !strings.Contains(testHarness.logs.String(), `"event":"security.limit_exceeded"`) {
		test.Errorf("limit denial not logged")
	}

	close(finish)
	if body := <-slowDone; body != "slow" {
		test.Fatalf("slow request: %q", body)
	}
	if reply, body := testHarness.get(testHarness.proxyURL(upstream, "/v1/fast"), "a"); reply.StatusCode != http.StatusOK || body != "fast" {
		test.Errorf("after release: status %d %q", reply.StatusCode, body)
	}
}

func TestConcurrencyLimiter(test *testing.T) {
	limiter := newConcurrencyLimiter([]string{"a", "b"})
	for attempt, want := range []bool{true, true, false} {
		if admitted := limiter.acquire("a", 2); admitted != want {
			test.Fatalf("attempt %d: admitted %v, want %v", attempt+1, admitted, want)
		}
	}
	if !limiter.acquire("b", 1) {
		test.Fatal("agents share a counter")
	}
	limiter.release("a")
	if !limiter.acquire("a", 2) {
		test.Fatal("release did not free a slot")
	}
	limiter.release("a")
	limiter.release("a")
	limiter.release("b")
	for agent, counter := range limiter.active {
		if counter.Load() != 0 {
			test.Errorf("%s: %d left open", agent, counter.Load())
		}
	}
	if limiter.acquire("unknown", 10) {
		test.Error("unknown agent admitted")
	}
}

func TestConcurrencyLimiterParallel(test *testing.T) {
	limiter := newConcurrencyLimiter([]string{"a"})
	const maximum = 5
	var admitted atomic.Int64
	var waitGroup sync.WaitGroup
	for range 200 {
		waitGroup.Go(func() {
			if limiter.acquire("a", maximum) {
				admitted.Add(1)
			}
		})
	}
	waitGroup.Wait()
	if admitted.Load() != maximum {
		test.Fatalf("admitted %d, want %d", admitted.Load(), maximum)
	}
}
