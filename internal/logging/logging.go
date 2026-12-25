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
	Lifecycle Class = "lifecycle"
)

// Classes lists all classes in a fixed order.
var Classes = []Class{Access, Security, Upstream, Config, Lifecycle}

// DefaultLevel returns the default level of a class.
func DefaultLevel(class Class) slog.Level {
	switch class {
	case Security, Upstream:
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

// Audit reports whether a class is part of the audit trail; audit classes
// cannot be set above their default level.
func Audit(class Class) bool { return class == Access || class == Security }

// ParseLevel parses error, warn, info or debug.
func ParseLevel(text string) (slog.Level, error) {
	switch strings.ToLower(text) {
	case "error":
		return slog.LevelError, nil
	case "warn":
		return slog.LevelWarn, nil
	case "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	}
	return 0, fmt.Errorf("unknown log level %q (error, warn, info, debug)", text)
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
	// Secrets are masked in every line (final pass); nil masks none.
	Secrets *redact.Set
}

// LevelsFromEnvironment reads LOG_LEVEL and LOG_LEVEL_<CLASS>. fileLevel is the
// level from the configuration file, used when LOG_LEVEL is unset.
func LevelsFromEnvironment(lookupEnvironment func(string) string, fileLevel string) (*slog.Level, map[Class]slog.Level, error) {
	var global *slog.Level
	globalText := lookupEnvironment("LOG_LEVEL")
	if globalText == "" {
		globalText = fileLevel
	}
	if globalText != "" {
		level, parseError := ParseLevel(globalText)
		if parseError != nil {
			return nil, nil, fmt.Errorf("LOG_LEVEL: %w", parseError)
		}
		global = &level
	}
	classes := map[Class]slog.Level{}
	for _, class := range Classes {
		classText := lookupEnvironment("LOG_LEVEL_" + strings.ToUpper(string(class)))
		if classText == "" {
			continue
		}
		level, parseError := ParseLevel(classText)
		if parseError != nil {
			return nil, nil, fmt.Errorf("LOG_LEVEL_%s: %w", strings.ToUpper(string(class)), parseError)
		}
		classes[class] = level
	}
	return global, classes, nil
}

// Logger writes log lines. It is safe for concurrent use.
type Logger struct {
	writeMutex sync.Mutex // held only while a finished line is written
	output     io.Writer
	text       bool                 // text instead of JSON
	levels     map[Class]slog.Level // fixed after New, lookup only
	now        func() time.Time
	secrets    *redact.Set // fixed after New
	failed     atomic.Bool
	suppressor suppressor
}

// New returns a Logger writing to output.
func New(output io.Writer, options Options) *Logger {
	logger := &Logger{output: output, text: options.Text, levels: map[Class]slog.Level{}, now: options.Now, secrets: options.Secrets}
	if logger.now == nil {
		logger.now = time.Now
	}
	for _, class := range Classes {
		level := DefaultLevel(class)
		if options.Level != nil {
			level = *options.Level
		}
		if classLevel, found := options.ClassLevels[class]; found {
			level = classLevel
		}
		if Audit(class) && level > DefaultLevel(class) {
			level = DefaultLevel(class)
		}
		logger.levels[class] = level
	}
	logger.suppressor.counts = map[string]*suppressorEntry{}
	return logger
}

// newHandler returns a handler that formats into lineBuffer. Handlers are
// cheap; one per line keeps formatting outside any lock.
func (logger *Logger) newHandler(lineBuffer *bytes.Buffer) slog.Handler {
	handlerOptions := &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: replaceAttribute}
	if logger.text {
		return slog.NewTextHandler(lineBuffer, handlerOptions)
	}
	return slog.NewJSONHandler(lineBuffer, handlerOptions)
}

func replaceAttribute(groups []string, attribute slog.Attr) slog.Attr {
	if len(groups) == 0 && attribute.Key == slog.TimeKey {
		return slog.String(slog.TimeKey, attribute.Value.Time().UTC().Format(time.RFC3339Nano))
	}
	if len(groups) == 0 && attribute.Key == slog.LevelKey {
		return slog.String(slog.LevelKey, strings.ToLower(attribute.Value.String()))
	}
	return attribute
}

// Enabled reports whether a line of this class and level is written.
func (logger *Logger) Enabled(class Class, level slog.Level) bool {
	return level >= logger.levels[class]
}

// Healthy reports whether the last write succeeded. The proxy refuses to
// forward while it is false (fail-closed).
func (logger *Logger) Healthy() bool { return !logger.failed.Load() }

// ErrorWrite is returned when a line could not be written.
var ErrorWrite = errors.New("log write failed")

// Log writes one line if the class and level are enabled.
func (logger *Logger) Log(class Class, level slog.Level, event, message string, attributes ...slog.Attr) error {
	if !logger.Enabled(class, level) {
		return nil
	}
	return logger.write(class, level, event, message, attributes)
}

// write formats and redacts a line in its own buffer, without a lock, and
// then writes it in one call under writeMutex, so lines never interleave.
func (logger *Logger) write(class Class, level slog.Level, event, message string, attributes []slog.Attr) error {
	var lineBuffer bytes.Buffer
	record := slog.NewRecord(logger.now(), level, message, 0)
	record.AddAttrs(slog.String("class", string(class)), slog.String("event", event))
	record.AddAttrs(attributes...)
	if handleError := logger.newHandler(&lineBuffer).Handle(context.Background(), record); handleError != nil {
		logger.failed.Store(true)
		return ErrorWrite
	}
	line, hits := logger.redactLine(lineBuffer.Bytes())
	logger.writeMutex.Lock()
	_, writeError := logger.output.Write(line)
	logger.failed.Store(writeError != nil)
	logger.writeMutex.Unlock()
	if writeError != nil {
		return ErrorWrite
	}
	if hits > 0 && event != "security.log_redacted" {
		// A hit is a bug in the code that built the line.
		return logger.write(Security, slog.LevelError, "security.log_redacted",
			"a secret value was removed from a log line", []slog.Attr{
				slog.String("affected_event", event), slog.Int("count", hits),
			})
	}
	return nil
}

func (logger *Logger) redactLine(line []byte) ([]byte, int) {
	hits := 0
	if secrets := logger.secrets; !secrets.Empty() {
		var counts redact.Counts
		line, counts = secrets.Replace(line)
		hits += counts.Total()
	}
	line, tokenHits := maskTokens(line)
	return line, hits + tokenHits
}

// maskTokens replaces anything that looks like an agent token.
func maskTokens(line []byte) ([]byte, int) {
	if !bytes.Contains(line, []byte("skp_")) {
		return line, 0
	}
	var output []byte
	masked := 0
	rest := line
	for {
		start := bytes.Index(rest, []byte("skp_"))
		if start < 0 {
			break
		}
		end := start + 4
		for end < len(rest) && isBase64URLCharacter(rest[end]) {
			end++
		}
		output = append(output, rest[:start]...)
		if end-(start+4) >= 20 {
			output = append(output, "skp_[REDACTED]"...)
			masked++
		} else {
			output = append(output, rest[start:end]...)
		}
		rest = rest[end:]
	}
	return append(output, rest...), masked
}

func isBase64URLCharacter(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' || character == '-' || character == '_'
}

// NewRequestID returns a random request id.
func NewRequestID() string {
	var random [8]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}

// Lines with the same key (agent, target, reason, area of the path) beyond
// suppressLimit per suppressWindow are summarized as
// security.deny_suppressed. Beyond suppressKeys distinct keys in a window,
// new keys are counted per group (agent, reason): an agent asking for
// random hosts or paths neither grows the map nor floods the log.
const (
	suppressLimit  = 10
	suppressWindow = time.Minute
	suppressKeys   = 1000
)

type suppressor struct {
	mutex  sync.Mutex
	start  time.Time
	counts map[string]*suppressorEntry
}

type suppressorEntry struct {
	count      int
	suppressed int
	attributes []slog.Attr
}

// AllowDenial counts a denial and reports whether to log it. group names
// the coarse class of the key (agent, reason), detail the key itself
// (host, area of the path); both appear in the summary line. Too many
// distinct keys in one window are counted per group, without the detail.
func (logger *Logger) AllowDenial(key string, group []slog.Attr, detail ...slog.Attr) bool {
	logger.suppressor.mutex.Lock()
	now := logger.now()
	var finished map[string]*suppressorEntry
	if now.Sub(logger.suppressor.start) >= suppressWindow {
		finished, logger.suppressor.counts, logger.suppressor.start = logger.suppressor.counts, map[string]*suppressorEntry{}, now
	}
	entry := logger.suppressor.counts[key]
	if entry == nil {
		attributes := append(slices.Clone(group), detail...)
		if len(logger.suppressor.counts) >= suppressKeys {
			var overflowKey strings.Builder
			overflowKey.WriteString("\x00overflow")
			for _, attribute := range group {
				overflowKey.WriteString("|" + attribute.String())
			}
			key, attributes = overflowKey.String(), append(slices.Clone(group), slog.Bool("many_keys", true))
		}
		if entry = logger.suppressor.counts[key]; entry == nil {
			entry = &suppressorEntry{attributes: attributes}
			logger.suppressor.counts[key] = entry
		}
	}
	entry.count++
	allow := entry.count <= suppressLimit
	if !allow {
		entry.suppressed++
	}
	logger.suppressor.mutex.Unlock()
	logger.emitSuppressed(finished)
	return allow
}

// FlushSuppressed writes summaries for a finished window; call it
// periodically.
func (logger *Logger) FlushSuppressed() {
	logger.suppressor.mutex.Lock()
	var finished map[string]*suppressorEntry
	if logger.now().Sub(logger.suppressor.start) >= suppressWindow {
		finished, logger.suppressor.counts, logger.suppressor.start = logger.suppressor.counts, map[string]*suppressorEntry{}, logger.now()
	}
	logger.suppressor.mutex.Unlock()
	logger.emitSuppressed(finished)
}

func (logger *Logger) emitSuppressed(entries map[string]*suppressorEntry) {
	keys := make([]string, 0, len(entries))
	for key, entry := range entries {
		if entry.suppressed > 0 {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		entry := entries[key]
		attributes := append(slices.Clone(entry.attributes), slog.Int("suppressed", entry.suppressed))
		_ = logger.Log(Security, slog.LevelWarn, "security.deny_suppressed", "repeated denials summarized", attributes...)
	}
}
