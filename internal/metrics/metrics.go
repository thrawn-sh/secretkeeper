// SPDX-License-Identifier: AGPL-3.0-or-later

// Package metrics keeps a few counters and writes them in the Prometheus
// text format. Labels never contain paths or hosts without a rule.
package metrics

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds counters and gauges.
type Registry struct {
	mu       sync.Mutex
	help     map[string]string
	kind     map[string]string
	counters map[string]map[string]float64 // name -> label string -> value
	Streams  atomic.Int64                  // open forwarded requests
	Tunnels  atomic.Int64                  // open CONNECT tunnels
}

// New returns a registry with the secretkeeper metrics declared.
func New() *Registry {
	r := &Registry{help: map[string]string{}, kind: map[string]string{}, counters: map[string]map[string]float64{}}
	r.declare("secretkeeper_requests_total", "counter", "Finished requests by agent, rule and status.")
	r.declare("secretkeeper_denied_total", "counter", "Denied requests by reason.")
	r.declare("secretkeeper_tunnels_total", "counter", "Finished CONNECT tunnels by agent.")
	r.declare("secretkeeper_redacted_total", "counter", "Secret values masked in responses, by secret name.")
	r.declare("secretkeeper_config_reloads_total", "counter", "Configuration reloads by result.")
	return r
}

func (r *Registry) declare(name, kind, help string) {
	r.help[name], r.kind[name] = help, kind
	r.counters[name] = map[string]float64{}
}

// Add adds v to a counter; labels are name/value pairs.
func (r *Registry) Add(name string, v float64, labels ...string) {
	var sb strings.Builder
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%s=%q", labels[i], labels[i+1])
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.counters[name]; ok {
		m[sb.String()] += v
	}
}

// Increment adds one.
func (r *Registry) Increment(name string, labels ...string) { r.Add(name, 1, labels...) }

// WriteTo writes all metrics, sorted.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	var sb strings.Builder
	names := make([]string, 0, len(r.counters))
	for n := range r.counters {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s %s\n", n, r.help[n], n, r.kind[n])
		keys := make([]string, 0, len(r.counters[n]))
		for k := range r.counters[n] {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if k == "" {
				fmt.Fprintf(&sb, "%s %g\n", n, r.counters[n][k])
			} else {
				fmt.Fprintf(&sb, "%s{%s} %g\n", n, k, r.counters[n][k])
			}
		}
	}
	r.mu.Unlock()
	fmt.Fprintf(&sb, "# HELP secretkeeper_open_streams Forwarded requests in progress.\n# TYPE secretkeeper_open_streams gauge\nsecretkeeper_open_streams %d\n", r.Streams.Load())
	fmt.Fprintf(&sb, "# HELP secretkeeper_open_tunnels CONNECT tunnels in progress.\n# TYPE secretkeeper_open_tunnels gauge\nsecretkeeper_open_tunnels %d\n", r.Tunnels.Load())
	n, err := io.WriteString(w, sb.String())
	return int64(n), err
}
