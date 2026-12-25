// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"strings"
	"testing"
	"time"
)

func TestWrite(test *testing.T) {
	registry := New()
	registry.Increment("secretkeeper_denied_total", "reason", "no_rule")
	registry.Increment("secretkeeper_denied_total", "reason", "no_rule")
	registry.Increment("secretkeeper_denied_total", "reason", "auth_missing")
	registry.Increment("unknown_metric")
	registry.Streams.Add(2)
	registry.Gauge("secretkeeper_open_connections", "Connections open on the proxy port.", func() int64 { return 7 })
	var builder strings.Builder
	_, _ = registry.WriteTo(&builder)
	output := builder.String()
	for _, want := range []string{
		"secretkeeper_denied_total{reason=\"auth_missing\"} 1\nsecretkeeper_denied_total{reason=\"no_rule\"} 2\n",
		"secretkeeper_open_streams 2\n",
		"# TYPE secretkeeper_open_connections gauge\nsecretkeeper_open_connections 7\n# HELP secretkeeper_open_streams",
		"# TYPE secretkeeper_requests_total counter\n",
	} {
		if !strings.Contains(output, want) {
			test.Errorf("missing %q in\n%s", want, output)
		}
	}
	if strings.Contains(output, "unknown_metric") {
		test.Error("undeclared metric written")
	}
}

func TestHistogram(test *testing.T) {
	registry := New()
	for _, duration := range []time.Duration{500 * time.Microsecond, time.Millisecond, 3 * time.Millisecond, 2 * time.Second, time.Hour, -time.Second} {
		registry.RequestDuration.Observe(duration)
	}
	var builder strings.Builder
	_, _ = registry.WriteTo(&builder)
	output := builder.String()
	for _, want := range []string{
		"# TYPE secretkeeper_request_duration_seconds histogram\n",
		// a duration on a bound belongs to its bucket; a negative one counts as zero
		"secretkeeper_request_duration_seconds_bucket{le=\"0.001\"} 3\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"0.0025\"} 3\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"0.005\"} 4\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"1\"} 4\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"2.5\"} 5\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"900\"} 5\n",
		"secretkeeper_request_duration_seconds_bucket{le=\"+Inf\"} 6\n",
		"secretkeeper_request_duration_seconds_sum 3602.0045\n",
		"secretkeeper_request_duration_seconds_count 6\n",
		// declared and empty
		"secretkeeper_upstream_duration_seconds_bucket{le=\"+Inf\"} 0\nsecretkeeper_upstream_duration_seconds_sum 0\nsecretkeeper_upstream_duration_seconds_count 0\n",
		"# TYPE secretkeeper_upstream_connections gauge\nsecretkeeper_upstream_connections 0\n",
	} {
		if !strings.Contains(output, want) {
			test.Errorf("missing %q in\n%s", want, output)
		}
	}
}
