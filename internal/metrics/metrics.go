// SPDX-License-Identifier: AGPL-3.0-or-later

// Package metrics keeps a few counters and gauges and writes them in the
// Prometheus text format. Labels never contain paths or hosts without a
// rule.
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
	gauges   map[string]func() int64       // read when the metrics are written
	Streams  atomic.Int64                  // open forwarded requests
	Tunnels  atomic.Int64                  // open CONNECT tunnels
}

// New returns a registry with the secretkeeper metrics declared.
func New() *Registry {
	registry := &Registry{
		help: map[string]string{}, kind: map[string]string{},
		counters: map[string]map[string]float64{}, gauges: map[string]func() int64{},
	}
	registry.declare("secretkeeper_requests_total", "Finished requests by agent, rule and status.")
	registry.declare("secretkeeper_denied_total", "Denied requests by reason.")
	registry.declare("secretkeeper_tunnels_total", "Finished CONNECT tunnels by agent.")
	registry.declare("secretkeeper_redacted_total", "Secret values masked in responses, by secret name.")
	registry.declare("secretkeeper_credentials_dropped_total", "Requests with client credentials that a rule with a secret did not forward, by agent and rule.")
	registry.declare("secretkeeper_connections_refused_total", "Connections reset because their source address held its share already, by listener.")
	registry.Gauge("secretkeeper_open_streams", "Forwarded requests in progress.", registry.Streams.Load)
	registry.Gauge("secretkeeper_open_tunnels", "CONNECT tunnels in progress.", registry.Tunnels.Load)
	return registry
}

// declare adds a counter.
func (registry *Registry) declare(name, help string) {
	registry.help[name], registry.kind[name] = help, "counter"
	registry.counters[name] = map[string]float64{}
}

// Gauge declares a gauge; read is called whenever the metrics are written.
func (registry *Registry) Gauge(name, help string, read func() int64) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	registry.help[name], registry.kind[name] = help, "gauge"
	registry.gauges[name] = read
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

// WriteTo writes all metrics, sorted by name.
func (registry *Registry) WriteTo(writer io.Writer) (int64, error) {
	var output strings.Builder
	registry.mutex.Lock()
	names := make([]string, 0, len(registry.kind))
	for name := range registry.kind {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(&output, "# HELP %s %s\n# TYPE %s %s\n", name, registry.help[name], name, registry.kind[name])
		if read, isGauge := registry.gauges[name]; isGauge {
			fmt.Fprintf(&output, "%s %d\n", name, read())
			continue
		}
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
	written, writeError := io.WriteString(writer, output.String())
	return int64(written), writeError
}
