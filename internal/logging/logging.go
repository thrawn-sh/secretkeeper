// SPDX-License-Identifier: AGPL-3.0-or-later

// Package logging writes structured log lines with classes, stable event
// codes and a final redaction pass. Writing never includes header values,
// bodies or query values; the redaction pass is the safety net for bugs.
package logging

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
)

// Class is a log class.
type Class string

// Log classes.
const (
	Access    Class = "access"
	Security  Class = "security"
	Upstream  Class = "upstream"
	Config    Class = "config"
	Admin     Class = "admin"
	Lifecycle Class = "lifecycle"
)

// Classes lists all classes in a fixed order.
var Classes = []Class{Access, Security, Upstream, Config, Admin, Lifecycle}

// DefaultLevel returns the default level of a class.
func DefaultLevel(c Class) slog.Level {
	switch c {
	case Security, Upstream:
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

// Audit reports whether a class is part of the audit trail; audit classes
// cannot be set above their default level.
func Audit(c Class) bool { return c == Access || c == Security || c == Admin }

// ParseLevel parses error, warn, info or debug.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(s) {
	case "error":
		return slog.LevelError, nil
	case "warn":
		return slog.LevelWarn, nil
	case "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	}
	return 0, fmt.Errorf("unknown log level %q (error, warn, info, debug)", s)
}

// Options configures a Logger.
type Options struct {
	Text bool // human-readable text instead of JSON
	// Level is the global level; nil keeps each class's default.
	Level *slog.Level
	// ClassLevels overrides the level per class.
	ClassLevels map[Class]slog.Level
	// Now returns the time; nil means time.Now.
	Now func() time.Time
}

// LevelsFromEnvironment reads LOG_LEVEL and LOG_LEVEL_<CLASS>. fileLevel is the
// level from the configuration file, used when LOG_LEVEL is unset.
func LevelsFromEnvironment(getenv func(string) string, fileLevel string) (*slog.Level, map[Class]slog.Level, error) {
	var global *slog.Level
	s := getenv("LOG_LEVEL")
	if s == "" {
		s = fileLevel
	}
	if s != "" {
		l, err := ParseLevel(s)
		if err != nil {
			return nil, nil, fmt.Errorf("LOG_LEVEL: %w", err)
		}
		global = &l
	}
	classes := map[Class]slog.Level{}
	for _, c := range Classes {
		v := getenv("LOG_LEVEL_" + strings.ToUpper(string(c)))
		if v == "" {
			continue
		}
		l, err := ParseLevel(v)
		if err != nil {
			return nil, nil, fmt.Errorf("LOG_LEVEL_%s: %w", strings.ToUpper(string(c)), err)
		}
		classes[c] = l
	}
	return global, classes, nil
}

// Logger writes log lines. It is safe for concurrent use.
type Logger struct {
	mu      sync.Mutex
	out     io.Writer
	buf     bytes.Buffer
	handler slog.Handler
	levels  map[Class]slog.Level // fixed after New, lookup only
	now     func() time.Time
	set     atomic.Pointer[redact.Set]
	failed  atomic.Bool
	supp    suppressor
}

// New returns a Logger writing to out.
func New(out io.Writer, opts Options) *Logger {
	l := &Logger{out: out, levels: map[Class]slog.Level{}, now: opts.Now}
	if l.now == nil {
		l.now = time.Now
	}
	for _, c := range Classes {
		lvl := DefaultLevel(c)
		if opts.Level != nil {
			lvl = *opts.Level
		}
		if cl, ok := opts.ClassLevels[c]; ok {
			lvl = cl
		}
		if Audit(c) && lvl > DefaultLevel(c) {
			lvl = DefaultLevel(c)
		}
		l.levels[c] = lvl
	}
	ho := &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: replaceAttr}
	if opts.Text {
		l.handler = slog.NewTextHandler(&l.buf, ho)
	} else {
		l.handler = slog.NewJSONHandler(&l.buf, ho)
	}
	l.supp.counts = map[string]*suppEntry{}
	return l
}

func replaceAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey {
		return slog.String(slog.TimeKey, a.Value.Time().UTC().Format(time.RFC3339Nano))
	}
	if len(groups) == 0 && a.Key == slog.LevelKey {
		return slog.String(slog.LevelKey, strings.ToLower(a.Value.String()))
	}
	return a
}

// SetSecrets replaces the patterns of the final redaction pass.
func (l *Logger) SetSecrets(s *redact.Set) { l.set.Store(s) }

// Enabled reports whether a line of this class and level is written.
func (l *Logger) Enabled(c Class, level slog.Level) bool { return level >= l.levels[c] }

// Healthy reports whether the last write succeeded. The proxy refuses to
// forward while it is false (fail-closed).
func (l *Logger) Healthy() bool { return !l.failed.Load() }

// ErrorWrite is returned when a line could not be written.
var ErrorWrite = errors.New("log write failed")

// Log writes one line if the class and level are enabled.
func (l *Logger) Log(c Class, level slog.Level, event, msg string, attrs ...slog.Attr) error {
	if !l.Enabled(c, level) {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.write(c, level, event, msg, attrs)
}

// write formats, redacts and writes a line; l.mu must be held.
func (l *Logger) write(c Class, level slog.Level, event, msg string, attrs []slog.Attr) error {
	l.buf.Reset()
	rec := slog.NewRecord(l.now(), level, msg, 0)
	rec.AddAttrs(slog.String("class", string(c)), slog.String("event", event))
	rec.AddAttrs(attrs...)
	if err := l.handler.Handle(context.Background(), rec); err != nil {
		l.failed.Store(true)
		return ErrorWrite
	}
	line := l.buf.Bytes()
	line, hits := l.redactLine(line)
	_, err := l.out.Write(line)
	l.failed.Store(err != nil)
	if err != nil {
		return ErrorWrite
	}
	if hits > 0 && event != "security.log_redacted" {
		// A hit is a bug in the code that built the line.
		return l.write(Security, slog.LevelError, "security.log_redacted",
			"a secret value was removed from a log line", []slog.Attr{
				slog.String("affected_event", event), slog.Int("count", hits),
			})
	}
	return nil
}

func (l *Logger) redactLine(line []byte) ([]byte, int) {
	hits := 0
	if s := l.set.Load(); !s.Empty() {
		var c redact.Counts
		line, c = s.Replace(line)
		hits += c.Total()
	}
	line, n := maskTokens(line)
	return line, hits + n
}

// maskTokens replaces anything that looks like an agent token.
func maskTokens(b []byte) ([]byte, int) {
	if !bytes.Contains(b, []byte("skp_")) {
		return b, 0
	}
	var out []byte
	n := 0
	rest := b
	for {
		i := bytes.Index(rest, []byte("skp_"))
		if i < 0 {
			break
		}
		j := i + 3
		for j < len(rest) && isB64URL(rest[j]) {
			j++
		}
		out = append(out, rest[:i]...)
		if j-(i+3) >= 20 {
			out = append(out, "skp_[REDACTED]"...)
			n++
		} else {
			out = append(out, rest[i:j]...)
		}
		rest = rest[j:]
	}
	return append(out, rest...), n
}

func isB64URL(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// NewRequestID returns a random request id.
func NewRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Lines with the same key (agent, target, reason) beyond suppressLimit per
// suppressWindow are summarized as security.deny_suppressed.
const (
	suppressLimit  = 10
	suppressWindow = time.Minute
)

type suppressor struct {
	mu     sync.Mutex
	start  time.Time
	counts map[string]*suppEntry
}

type suppEntry struct {
	n          int
	suppressed int
	attrs      []slog.Attr
}

// AllowDenial counts a denial and reports whether to log it. attrs
// describe the key and are used in the summary line.
func (l *Logger) AllowDenial(key string, attrs ...slog.Attr) bool {
	l.supp.mu.Lock()
	now := l.now()
	var flush map[string]*suppEntry
	if now.Sub(l.supp.start) >= suppressWindow {
		flush, l.supp.counts, l.supp.start = l.supp.counts, map[string]*suppEntry{}, now
	}
	e := l.supp.counts[key]
	if e == nil {
		e = &suppEntry{attrs: attrs}
		l.supp.counts[key] = e
	}
	e.n++
	allow := e.n <= suppressLimit
	if !allow {
		e.suppressed++
	}
	l.supp.mu.Unlock()
	l.emitSuppressed(flush)
	return allow
}

// FlushSuppressed writes summaries for a finished window; call it
// periodically.
func (l *Logger) FlushSuppressed() {
	l.supp.mu.Lock()
	var flush map[string]*suppEntry
	if l.now().Sub(l.supp.start) >= suppressWindow {
		flush, l.supp.counts, l.supp.start = l.supp.counts, map[string]*suppEntry{}, l.now()
	}
	l.supp.mu.Unlock()
	l.emitSuppressed(flush)
}

func (l *Logger) emitSuppressed(m map[string]*suppEntry) {
	keys := make([]string, 0, len(m))
	for k, e := range m {
		if e.suppressed > 0 {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		e := m[k]
		attrs := append(slices.Clone(e.attrs), slog.Int("suppressed", e.suppressed))
		_ = l.Log(Security, slog.LevelWarn, "security.deny_suppressed", "repeated denials summarized", attrs...)
	}
}
