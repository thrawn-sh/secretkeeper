// SPDX-License-Identifier: AGPL-3.0-or-later

package metrics

import (
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	r := New()
	r.Increment("secretkeeper_denied_total", "reason", "no_rule")
	r.Increment("secretkeeper_denied_total", "reason", "no_rule")
	r.Increment("secretkeeper_denied_total", "reason", "auth_missing")
	r.Increment("unknown_metric")
	r.Streams.Add(2)
	var sb strings.Builder
	_, _ = r.WriteTo(&sb)
	out := sb.String()
	for _, want := range []string{
		"secretkeeper_denied_total{reason=\"auth_missing\"} 1\nsecretkeeper_denied_total{reason=\"no_rule\"} 2\n",
		"secretkeeper_open_streams 2\n",
		"# TYPE secretkeeper_requests_total counter\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "unknown_metric") {
		t.Error("undeclared metric written")
	}
}
