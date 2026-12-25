// SPDX-License-Identifier: AGPL-3.0-or-later

// Package metrics keeps a few counters, gauges and histograms and writes
// them in the Prometheus text format. Labels never contain paths or hosts
// without a rule.
package metrics

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Registry holds counters, gauges and histograms.
type Registry struct {
	mutex      sync.Mutex
	help       map[string]string
	kind       map[string]string
	counters   map[string]map[string]float64 // name -> label string -> value
	gauges     map[string]func() int64       // read when the metrics are written
	histograms map[string]*Histogram
	Streams    atomic.Int64 // open forwarded requests
	Tunnels    atomic.Int64 // open CONNECT tunnels
	// UpstreamConnections are the open connections to upstreams, in use or
	// idle in a pool; tunnels are not among them.
	UpstreamConnections atomic.Int64
	// RequestDuration is the time of forwarded requests from their arrival
	// to the end of the response, UpstreamDuration the time an upstream
	// took for its response headers.
	RequestDuration, UpstreamDuration Histogram
}

// durationBounds are the upper bounds of the histogram buckets in seconds:
// from the proxy's own share of a small request to a stream of a quarter
// of an hour.
var durationBounds = [...]float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 900}

// Histogram counts durations in fixed buckets. It has no labels, so its
// size does not depend on the configuration.
type Histogram struct {
	// buckets count the durations up to each bound that are above the
	// bound before; the last one counts everything beyond.
	buckets     [len(durationBounds) + 1]atomic.Uint64
	nanoseconds atomic.Int64
}

// Observe counts one duration.
func (histogram *Histogram) Observe(duration time.Duration) {
	duration = max(duration, 0)
	bucket := len(durationBounds)
	for index, bound := range durationBounds {
		if duration.Seconds() <= bound {
			bucket = index
			break
		}
	}
	histogram.buckets[bucket].Add(1)
	histogram.nanoseconds.Add(int64(duration))
}

// write adds the histogram in the text format: cumulative buckets, the
// sum in seconds and the count.
func (histogram *Histogram) write(output *strings.Builder, name string) {
	count := uint64(0)
	for index, bound := range durationBounds {
		count += histogram.buckets[index].Load()
		fmt.Fprintf(output, "%s_bucket{le=\"%g\"} %d\n", name, bound, count)
	}
	count += histogram.buckets[len(durationBounds)].Load()
	fmt.Fprintf(output, "%s_bucket{le=\"+Inf\"} %d\n", name, count)
	fmt.Fprintf(output, "%s_sum %g\n%s_count %d\n", name, time.Duration(histogram.nanoseconds.Load()).Seconds(), name, count)
}

// New returns a registry with the secretkeeper metrics declared.
func New() *Registry {
	registry := &Registry{
		help: map[string]string{}, kind: map[string]string{},
		counters: map[string]map[string]float64{}, gauges: map[string]func() int64{}, histograms: map[string]*Histogram{},
	}
	registry.declare("secretkeeper_requests_total", "Finished requests by agent, rule and status.")
	registry.declare("secretkeeper_denied_total", "Denied requests by reason.")
	registry.declare("secretkeeper_tunnels_total", "Finished CONNECT tunnels by agent.")
	registry.declare("secretkeeper_redacted_total", "Secret values masked in responses, by secret name.")
	registry.declare("secretkeeper_credentials_dropped_total", "Requests with client credentials that a rule with a secret did not forward, by agent and rule.")
	registry.declare("secretkeeper_connections_refused_total", "Connections reset because their source address held its share already, by listener.")
	registry.declare("secretkeeper_upstream_connections_opened_total", "Connections opened to upstreams. Few of them for many requests means the connections are reused.")
	registry.Gauge("secretkeeper_open_streams", "Forwarded requests in progress.", registry.Streams.Load)
	registry.Gauge("secretkeeper_open_tunnels", "CONNECT tunnels in progress.", registry.Tunnels.Load)
	registry.Gauge("secretkeeper_upstream_connections", "Open connections to upstreams, in use or idle.", registry.UpstreamConnections.Load)
	registry.histogram("secretkeeper_request_duration_seconds", "Duration of forwarded requests, from their arrival to the end of the response.", &registry.RequestDuration)
	registry.histogram("secretkeeper_upstream_duration_seconds", "Time upstreams took from a request to the response headers.", &registry.UpstreamDuration)
	return registry
}

// histogram declares a histogram.
func (registry *Registry) histogram(name, help string, histogram *Histogram) {
	registry.help[name], registry.kind[name] = help, "histogram"
	registry.histograms[name] = histogram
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
		if histogram, isHistogram := registry.histograms[name]; isHistogram {
			histogram.write(&output, name)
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
