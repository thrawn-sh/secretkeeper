// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// concurrencyLimiter counts open requests per agent; the map is fixed at start.
type concurrencyLimiter struct {
	active map[string]*atomic.Int64
}

func newConcurrencyLimiter(agents []string) concurrencyLimiter {
	limiter := concurrencyLimiter{active: make(map[string]*atomic.Int64, len(agents))}
	for _, agent := range agents {
		limiter.active[agent] = new(atomic.Int64)
	}
	return limiter
}

// acquire never admits more than maximum, also with concurrent attempts.
func (limiter *concurrencyLimiter) acquire(agent string, maximum int) bool {
	counter := limiter.active[agent]
	if counter == nil {
		return false
	}
	if counter.Add(1) > int64(maximum) {
		counter.Add(-1)
		return false
	}
	return true
}

func (limiter *concurrencyLimiter) release(agent string) {
	if counter := limiter.active[agent]; counter != nil {
		counter.Add(-1)
	}
}

// rateLimiter meters requests per agent; the map is fixed at start.
type rateLimiter struct {
	meters map[string]*requestMeter
}

// requestMeter is a leaky bucket that holds one minute's allowance.
type requestMeter struct {
	mutex   sync.Mutex
	level   float64
	updated time.Time
}

func newRateLimiter(agents []string) rateLimiter {
	limiter := rateLimiter{meters: make(map[string]*requestMeter, len(agents))}
	for _, agent := range agents {
		limiter.meters[agent] = new(requestMeter)
	}
	return limiter
}

// admit does not count a refused request; retryAfterSeconds says when one fits.
func (limiter *rateLimiter) admit(agent string, perMinute int, now time.Time) (admitted bool, retryAfterSeconds int) {
	meter := limiter.meters[agent]
	if meter == nil || perMinute < 1 {
		return false, 1
	}
	perSecond := float64(perMinute) / 60
	meter.mutex.Lock()
	defer meter.mutex.Unlock()
	if elapsed := now.Sub(meter.updated).Seconds(); elapsed > 0 {
		meter.level = max(0, meter.level-elapsed*perSecond)
		meter.updated = now
	}
	excess := meter.level + 1 - float64(perMinute)
	if excess <= 0 {
		meter.level++
		return true, 0
	}
	return false, max(1, int(math.Ceil(excess/perSecond)))
}
