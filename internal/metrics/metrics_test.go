// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"strings"
	"testing"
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
