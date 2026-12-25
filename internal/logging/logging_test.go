// SPDX-License-Identifier: AGPL-3.0-or-later

package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

func lines(test *testing.T, buffer *bytes.Buffer) []map[string]any {
	test.Helper()
	var parsed []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buffer.String()), "\n") {
		if line == "" {
			continue
		}
		fields := map[string]any{}
		if unmarshalError := json.Unmarshal([]byte(line), &fields); unmarshalError != nil {
			test.Fatalf("not JSON: %q", line)
		}
		parsed = append(parsed, fields)
	}
	return parsed
}

func TestFields(test *testing.T) {
	var buffer bytes.Buffer
	logger := New(&buffer, Options{Now: func() time.Time { return time.Date(2026, 12, 24, 10, 0, 0, 0, time.FixedZone("x", 3600)) }})
	if logError := logger.Log(Access, slog.LevelInfo, "access.forwarded", "forwarded", slog.String("agent", "a")); logError != nil {
		test.Fatal(logError)
	}
	fields := lines(test, &buffer)[0]
	want := map[string]any{"time": "2026-12-24T09:00:00Z", "level": "info", "class": "access", "event": "access.forwarded", "msg": "forwarded", "agent": "a"}
	for key, value := range want {
		if fields[key] != value {
			test.Errorf("%s = %v, want %v", key, fields[key], value)
		}
	}
}

func TestLevels(test *testing.T) {
	errorLevel := slog.LevelError
	var buffer bytes.Buffer
	logger := New(&buffer, Options{Level: &errorLevel, ClassLevels: map[Class]slog.Level{Upstream: slog.LevelDebug}})
	// audit classes ignore a higher global level
	if !logger.Enabled(Access, slog.LevelInfo) || !logger.Enabled(Security, slog.LevelWarn) {
		test.Error("audit classes must stay on")
	}
	if logger.Enabled(Config, slog.LevelInfo) || logger.Enabled(Lifecycle, slog.LevelWarn) {
		test.Error("global error level not applied")
	}
	if !logger.Enabled(Upstream, slog.LevelDebug) {
		test.Error("class override not applied")
	}
	defaultLogger := New(&buffer, Options{})
	if defaultLogger.Enabled(Security, slog.LevelInfo) || !defaultLogger.Enabled(Security, slog.LevelWarn) || defaultLogger.Enabled(Access, slog.LevelDebug) {
		test.Error("defaults")
	}
}

func TestLevelsFromEnvironment(test *testing.T) {
	environment := map[string]string{"LOG_LEVEL_UPSTREAM": "debug"}
	lookup := func(key string) string { return environment[key] }
	global, classes, levelError := LevelsFromEnvironment(lookup, "warn")
	if levelError != nil || *global != slog.LevelWarn || classes[Upstream] != slog.LevelDebug {
		test.Fatalf("%v %v %v", global, classes, levelError)
	}
	environment["LOG_LEVEL"] = "loud"
	if _, _, levelError := LevelsFromEnvironment(lookup, ""); levelError == nil {
		test.Fatal("bad level accepted")
	}
}

func TestRedactionPass(test *testing.T) {
	const canary = "canary-secret-1234"
	var buffer bytes.Buffer
	logger := New(&buffer, Options{Secrets: redact.NewSet([]*secret.Value{secret.New("api", []byte(canary))})})
	_ = logger.Log(Upstream, slog.LevelWarn, "upstream.tls_failed", "oops", slog.String("detail", "url?key="+canary))
	_ = logger.Log(Upstream, slog.LevelWarn, "upstream.tls_failed", "oops", slog.String("detail", "token skp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	output := buffer.String()
	if strings.Contains(output, canary) || strings.Contains(output, "skp_AAAA") {
		test.Fatalf("leak: %s", output)
	}
	parsed := lines(test, &buffer)
	if len(parsed) != 4 || parsed[1]["event"] != "security.log_redacted" || parsed[1]["level"] != "error" {
		test.Fatalf("lines: %v", parsed)
	}
	// "skp_" alone or short is not a token
	buffer.Reset()
	_ = logger.Log(Upstream, slog.LevelWarn, "x", "prefix skp_ and skp_short")
	if strings.Contains(buffer.String(), "REDACTED") {
		test.Fatal(buffer.String())
	}
}

type failingWriter struct{ fail bool }

func (writer *failingWriter) Write(data []byte) (int, error) {
	if writer.fail {
		return 0, errors.New("disk full")
	}
	return len(data), nil
}

func TestFailClosed(test *testing.T) {
	writer := &failingWriter{fail: true}
	logger := New(writer, Options{})
	if logError := logger.Log(Security, slog.LevelWarn, "x", "y"); !errors.Is(logError, ErrorWrite) || logger.Healthy() {
		test.Fatal("write error not reported")
	}
	writer.fail = false
	if logError := logger.Log(Security, slog.LevelWarn, "x", "y"); logError != nil || !logger.Healthy() {
		test.Fatal("recovery")
	}
}

func TestSuppression(test *testing.T) {
	var buffer bytes.Buffer
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	logger := New(&buffer, Options{Now: func() time.Time { return now }})
	logged := 0
	for range 25 {
		if logger.AllowDenial("a|h|no_rule", []slog.Attr{slog.String("agent", "a")}, slog.String("host", "h")) {
			logged++
		}
	}
	if logged != suppressLimit {
		test.Fatalf("logged %d", logged)
	}
	if buffer.Len() != 0 {
		test.Fatal("summary too early")
	}
	now = now.Add(time.Minute)
	logger.FlushSuppressed()
	parsed := lines(test, &buffer)
	if len(parsed) != 1 || parsed[0]["event"] != "security.deny_suppressed" || parsed[0]["suppressed"] != float64(15) || parsed[0]["agent"] != "a" || parsed[0]["host"] != "h" {
		test.Fatalf("%v", parsed)
	}
	if !logger.AllowDenial("a|h|no_rule", nil) {
		test.Fatal("new window should allow")
	}
}

func TestConcurrentLinesStayWhole(test *testing.T) {
	const canary = "concurrent-canary-secret"
	var buffer bytes.Buffer
	logger := New(&buffer, Options{Secrets: redact.NewSet([]*secret.Value{secret.New("api", []byte(canary))})})
	long := strings.Repeat("x", 8<<10) // larger than an atomic pipe write
	var waitGroup sync.WaitGroup
	for index := range 50 {
		waitGroup.Go(func() {
			detail := long
			if index%10 == 0 {
				detail += canary
			}
			_ = logger.Log(Upstream, slog.LevelWarn, "upstream.timeout", "slow", slog.String("detail", detail))
		})
	}
	waitGroup.Wait()
	if strings.Contains(buffer.String(), canary) {
		test.Fatal("secret in log")
	}
	parsed := lines(test, &buffer) // fails on any interleaved line
	redactedLines := 0
	for _, line := range parsed {
		if line["event"] == "security.log_redacted" {
			redactedLines++
		}
	}
	if len(parsed) != 55 || redactedLines != 5 {
		test.Fatalf("%d lines, %d redaction notices", len(parsed), redactedLines)
	}
}

// An agent asking for ever new hosts does not grow the suppressor map:
// beyond suppressKeys keys, new keys share one per group.
func TestSuppressionKeyLimit(test *testing.T) {
	var buffer bytes.Buffer
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	logger := New(&buffer, Options{Now: func() time.Time { return now }})
	logged := 0
	for index := range suppressKeys + 500 {
		if logger.AllowDenial(fmt.Sprintf("a|host-%d|no_rule", index), []slog.Attr{slog.String("agent", "a"), slog.String("reason", "no_rule")}, slog.String("host", fmt.Sprintf("host-%d", index))) {
			logged++
		}
	}
	if logged != suppressKeys+suppressLimit {
		test.Fatalf("logged %d", logged)
	}
	if size := len(logger.suppressor.counts); size != suppressKeys+1 {
		test.Fatalf("map size %d", size)
	}
	// Another agent still gets its own lines.
	if !logger.AllowDenial("b|host-x|no_rule", []slog.Attr{slog.String("agent", "b"), slog.String("reason", "no_rule")}, slog.String("host", "host-x")) {
		test.Fatal("other agent suppressed")
	}
	now = now.Add(time.Minute)
	logger.FlushSuppressed()
	parsed := lines(test, &buffer)
	// The summary of the shared key names the group, not one of its hosts.
	if len(parsed) != 1 || parsed[0]["suppressed"] != float64(500-suppressLimit) || parsed[0]["agent"] != "a" || parsed[0]["many_keys"] != true || parsed[0]["host"] != nil {
		test.Fatalf("%v", parsed)
	}
}
