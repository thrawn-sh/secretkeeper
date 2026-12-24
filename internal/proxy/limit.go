// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import "sync"

// concurrencyLimiter counts the open requests of each agent.
type concurrencyLimiter struct {
	mutex  sync.Mutex
	active map[string]int
}

// acquire counts one more open request for agent, unless maximum are
// already open.
func (limiter *concurrencyLimiter) acquire(agent string, maximum int) bool {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	if limiter.active == nil {
		limiter.active = map[string]int{}
	}
	if limiter.active[agent] >= maximum {
		return false
	}
	limiter.active[agent]++
	return true
}

// release ends one open request of agent.
func (limiter *concurrencyLimiter) release(agent string) {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	if limiter.active[agent] <= 1 {
		delete(limiter.active, agent)
		return
	}
	limiter.active[agent]--
}
