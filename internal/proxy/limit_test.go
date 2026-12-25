// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestRateLimitPerAgent(test *testing.T) {
	upstream, roots := tlsUpstream(test, &echoHandler{}, false)
	testHarness := newHarness(test, basicService(upstreamPort(upstream), ""), harnessOptions{roots: roots})
	testHarness.configuration.Agent("a").MaxRequestsPerMinute = 3

	// The allowance of a minute may be used at once; denied requests count
	// like forwarded ones.
	for attempt, path := range []string{"/v1/x", "/outside", "/v1/x"} {
		want := http.StatusOK
		if path == "/outside" {
			want = http.StatusForbidden
		}
		if reply, _ := testHarness.get(testHarness.proxyURL(upstream, path), "a"); reply.StatusCode != want {
			test.Fatalf("request %d: status %d, want %d", attempt+1, reply.StatusCode, want)
		}
	}
	reply, body := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), "a")
	if reply.StatusCode != http.StatusTooManyRequests {
		test.Fatalf("fourth request within the minute: status %d", reply.StatusCode)
	}
	// Three a minute: the next one fits after 20 seconds.
	if retryAfter := reply.Header.Get("Retry-After"); retryAfter != "20" {
		test.Errorf("Retry-After %q, want 20", retryAfter)
	}
	if !strings.Contains(body, `"code":"rate_limit"`) || !strings.Contains(body, "too many requests") {
		test.Errorf("body %q", body)
	}
	lines := testHarness.logLines(`"event":"security.limit_exceeded"`, `"reason":"rate_limit"`)
	if len(lines) != 1 || !strings.Contains(lines[0], `"limit":3`) || !strings.Contains(lines[0], `"retry_after":20`) {
		test.Errorf("rate limit lines: %q", lines)
	}
	// A request without a valid token does not use the allowance of an agent.
	if reply, _ := testHarness.get(testHarness.proxyURL(upstream, "/v1/x"), ""); reply.StatusCode != http.StatusProxyAuthRequired {
		test.Errorf("request without a token: status %d", reply.StatusCode)
	}
}

func TestRateLimiter(test *testing.T) {
	limiter := newRateLimiter([]string{"a", "b"})
	start := time.Now()
	const perMinute = 120 // two a second
	for attempt := range perMinute {
		if admitted, _ := limiter.admit("a", perMinute, start); !admitted {
			test.Fatalf("request %d of the first minute's allowance refused", attempt+1)
		}
	}
	admitted, retryAfterSeconds := limiter.admit("a", perMinute, start)
	if admitted || retryAfterSeconds != 1 {
		test.Fatalf("beyond the allowance: admitted %v, retry after %d", admitted, retryAfterSeconds)
	}
	// Refused requests are not counted: half a second later exactly one fits.
	later := start.Add(500 * time.Millisecond)
	if admitted, _ := limiter.admit("a", perMinute, later); !admitted {
		test.Fatal("nothing drained in half a second")
	}
	if admitted, _ := limiter.admit("a", perMinute, later); admitted {
		test.Fatal("two requests fit after half a second")
	}
	// Agents do not share a meter.
	if admitted, _ := limiter.admit("b", perMinute, start); !admitted {
		test.Fatal("agents share a meter")
	}
	// A long pause refills one minute's allowance, not more.
	muchLater := start.Add(time.Hour)
	count := 0
	for {
		admitted, _ := limiter.admit("a", perMinute, muchLater)
		if !admitted {
			break
		}
		count++
	}
	if count != perMinute {
		test.Fatalf("after an hour %d requests fit, want %d", count, perMinute)
	}
	// A slow rate names the wait in whole seconds, rounded up.
	slow := newRateLimiter([]string{"a"})
	if admitted, _ := slow.admit("a", 1, start); !admitted {
		test.Fatal("first request at one a minute refused")
	}
	if admitted, retryAfterSeconds := slow.admit("a", 1, start.Add(1500*time.Millisecond)); admitted || retryAfterSeconds != 59 {
		test.Fatalf("one a minute, 1.5 s later: admitted %v, retry after %d, want 59", admitted, retryAfterSeconds)
	}
	if admitted, _ := limiter.admit("unknown", perMinute, start); admitted {
		test.Error("unknown agent admitted")
	}
}

func TestRateLimiterParallel(test *testing.T) {
	limiter := newRateLimiter([]string{"a"})
	const perMinute = 50
	now := time.Now()
	var admitted atomic.Int64
	var waitGroup sync.WaitGroup
	for range 400 {
		waitGroup.Go(func() {
			if passed, _ := limiter.admit("a", perMinute, now); passed {
				admitted.Add(1)
			}
		})
	}
	waitGroup.Wait()
	if admitted.Load() != perMinute {
		test.Fatalf("admitted %d, want %d", admitted.Load(), perMinute)
	}
}
