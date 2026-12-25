// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// concurrencyLimiter counts the open requests of each agent. The agents
// are fixed at start, so the map is only read after newConcurrencyLimiter.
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

// acquire counts one more open request for agent, unless maximum are
// already open. A refused attempt raises the counter only for a moment,
// so concurrent attempts never admit more than maximum.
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

// release ends one open request of agent.
func (limiter *concurrencyLimiter) release(agent string) {
	if counter := limiter.active[agent]; counter != nil {
		counter.Add(-1)
	}
}

// rateLimiter meters the requests of each agent. Like the concurrency
// limiter, its map is only read after newRateLimiter.
type rateLimiter struct {
	meters map[string]*requestMeter
}

// requestMeter is a leaky bucket: every admitted request raises the level
// by one, and the level drains at the agent's rate. A request is admitted
// while the level stays within one minute's allowance, so an agent may send
// that many at once and then as many as drain.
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

// admit counts one request of agent at the given time. A refused request
// is not counted; retryAfterSeconds then says when the next one fits.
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
