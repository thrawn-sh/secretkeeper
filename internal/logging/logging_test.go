// SPDX-License-Identifier: AGPL-3.0-or-later

package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

func lines(t *testing.T, b *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if l == "" {
			continue
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func TestFields(t *testing.T) {
	var b bytes.Buffer
	l := New(&b, Options{Now: func() time.Time { return time.Date(2026, 12, 24, 10, 0, 0, 0, time.FixedZone("x", 3600)) }})
	if err := l.Log(Access, slog.LevelInfo, "access.forwarded", "forwarded", slog.String("agent", "a")); err != nil {
		t.Fatal(err)
	}
	m := lines(t, &b)[0]
	want := map[string]any{"time": "2026-12-24T09:00:00Z", "level": "info", "class": "access", "event": "access.forwarded", "msg": "forwarded", "agent": "a"}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
}

func TestLevels(t *testing.T) {
	errLvl := slog.LevelError
	var b bytes.Buffer
	l := New(&b, Options{Level: &errLvl, ClassLevels: map[Class]slog.Level{Upstream: slog.LevelDebug}})
	// audit classes ignore a higher global level
	if !l.Enabled(Access, slog.LevelInfo) || !l.Enabled(Security, slog.LevelWarn) || !l.Enabled(Admin, slog.LevelInfo) {
		t.Error("audit classes must stay on")
	}
	if l.Enabled(Config, slog.LevelInfo) || l.Enabled(Lifecycle, slog.LevelWarn) {
		t.Error("global error level not applied")
	}
	if !l.Enabled(Upstream, slog.LevelDebug) {
		t.Error("class override not applied")
	}
	d := New(&b, Options{})
	if d.Enabled(Security, slog.LevelInfo) || !d.Enabled(Security, slog.LevelWarn) || d.Enabled(Access, slog.LevelDebug) {
		t.Error("defaults")
	}
}

func TestLevelsFromEnv(t *testing.T) {
	env := map[string]string{"LOG_LEVEL_UPSTREAM": "debug"}
	g, c, err := LevelsFromEnvironment(func(k string) string { return env[k] }, "warn")
	if err != nil || *g != slog.LevelWarn || c[Upstream] != slog.LevelDebug {
		t.Fatalf("%v %v %v", g, c, err)
	}
	env["LOG_LEVEL"] = "loud"
	if _, _, err := LevelsFromEnvironment(func(k string) string { return env[k] }, ""); err == nil {
		t.Fatal("bad level accepted")
	}
}

func TestRedactionPass(t *testing.T) {
	const canary = "canary-secret-1234"
	var b bytes.Buffer
	l := New(&b, Options{})
	l.SetSecrets(redact.NewSet([]*secret.Value{secret.New("api", []byte(canary))}))
	_ = l.Log(Upstream, slog.LevelWarn, "upstream.tls_failed", "oops", slog.String("detail", "url?key="+canary))
	_ = l.Log(Upstream, slog.LevelWarn, "upstream.tls_failed", "oops", slog.String("detail", "token skp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	out := b.String()
	if strings.Contains(out, canary) || strings.Contains(out, "skp_AAAA") {
		t.Fatalf("leak: %s", out)
	}
	ls := lines(t, &b)
	if len(ls) != 4 || ls[1]["event"] != "security.log_redacted" || ls[1]["level"] != "error" {
		t.Fatalf("lines: %v", ls)
	}
	// "skp_" alone or short is not a token
	b.Reset()
	_ = l.Log(Upstream, slog.LevelWarn, "x", "prefix skp_ and skp_short")
	if strings.Contains(b.String(), "REDACTED") {
		t.Fatal(b.String())
	}
}

type failWriter struct{ fail bool }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.fail {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func TestFailClosed(t *testing.T) {
	w := &failWriter{fail: true}
	l := New(w, Options{})
	if err := l.Log(Security, slog.LevelWarn, "x", "y"); !errors.Is(err, ErrorWrite) || l.Healthy() {
		t.Fatal("write error not reported")
	}
	w.fail = false
	if err := l.Log(Security, slog.LevelWarn, "x", "y"); err != nil || !l.Healthy() {
		t.Fatal("recovery")
	}
}

func TestSuppression(t *testing.T) {
	var b bytes.Buffer
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := New(&b, Options{Now: func() time.Time { return now }})
	logged := 0
	for range 25 {
		if l.AllowDenial("a|h|no_rule", slog.String("agent", "a")) {
			logged++
		}
	}
	if logged != suppressLimit {
		t.Fatalf("logged %d", logged)
	}
	if b.Len() != 0 {
		t.Fatal("summary too early")
	}
	now = now.Add(time.Minute)
	l.FlushSuppressed()
	ls := lines(t, &b)
	if len(ls) != 1 || ls[0]["event"] != "security.deny_suppressed" || ls[0]["suppressed"] != float64(15) || ls[0]["agent"] != "a" {
		t.Fatalf("%v", ls)
	}
	if !l.AllowDenial("a|h|no_rule") {
		t.Fatal("new window should allow")
	}
}
