// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import "sync/atomic"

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
