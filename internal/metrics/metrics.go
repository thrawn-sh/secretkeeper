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
	mutex    sync.Mutex
	help     map[string]string
	kind     map[string]string
	counters map[string]map[string]float64 // name -> label string -> value
	Streams  atomic.Int64                  // open forwarded requests
	Tunnels  atomic.Int64                  // open CONNECT tunnels
}

// New returns a registry with the secretkeeper metrics declared.
func New() *Registry {
	registry := &Registry{help: map[string]string{}, kind: map[string]string{}, counters: map[string]map[string]float64{}}
	registry.declare("secretkeeper_requests_total", "counter", "Finished requests by agent, rule and status.")
	registry.declare("secretkeeper_denied_total", "counter", "Denied requests by reason.")
	registry.declare("secretkeeper_tunnels_total", "counter", "Finished CONNECT tunnels by agent.")
	registry.declare("secretkeeper_redacted_total", "counter", "Secret values masked in responses, by secret name.")
	registry.declare("secretkeeper_credentials_dropped_total", "counter", "Requests with client credentials that a rule with a secret did not forward, by agent and rule.")
	return registry
}

func (registry *Registry) declare(name, kind, help string) {
	registry.help[name], registry.kind[name] = help, kind
	registry.counters[name] = map[string]float64{}
}

// Add adds amount to a counter; labels are name/value pairs.
func (registry *Registry) Add(name string, amount float64, labels ...string) {
	var labelText strings.Builder
	for index := 0; index+1 < len(labels); index += 2 {
		if index > 0 {
			labelText.WriteByte(',')
		}
		fmt.Fprintf(&labelText, "%s=%q", labels[index], labels[index+1])
	}
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	if counter, declared := registry.counters[name]; declared {
		counter[labelText.String()] += amount
	}
}

// Increment adds one.
func (registry *Registry) Increment(name string, labels ...string) { registry.Add(name, 1, labels...) }

// WriteTo writes all metrics, sorted.
func (registry *Registry) WriteTo(writer io.Writer) (int64, error) {
	registry.mutex.Lock()
	var output strings.Builder
	names := make([]string, 0, len(registry.counters))
	for name := range registry.counters {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&output, "# HELP %s %s\n# TYPE %s %s\n", name, registry.help[name], name, registry.kind[name])
		labelSets := make([]string, 0, len(registry.counters[name]))
		for labelSet := range registry.counters[name] {
			labelSets = append(labelSets, labelSet)
		}
		slices.Sort(labelSets)
		for _, labelSet := range labelSets {
			if labelSet == "" {
				fmt.Fprintf(&output, "%s %g\n", name, registry.counters[name][labelSet])
			} else {
				fmt.Fprintf(&output, "%s{%s} %g\n", name, labelSet, registry.counters[name][labelSet])
			}
		}
	}
	registry.mutex.Unlock()
	fmt.Fprintf(&output, "# HELP secretkeeper_open_streams Forwarded requests in progress.\n# TYPE secretkeeper_open_streams gauge\nsecretkeeper_open_streams %d\n", registry.Streams.Load())
	fmt.Fprintf(&output, "# HELP secretkeeper_open_tunnels CONNECT tunnels in progress.\n# TYPE secretkeeper_open_tunnels gauge\nsecretkeeper_open_tunnels %d\n", registry.Tunnels.Load())
	written, writeError := io.WriteString(writer, output.String())
	return int64(written), writeError
}
