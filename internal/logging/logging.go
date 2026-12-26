// SPDX-License-Identifier: AGPL-3.0-or-later

// Package logging writes structured lines with classes and stable event codes;
// a final redaction pass is the safety net for bugs.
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

type Class string

const (
	Access    Class = "access"
	Security  Class = "security"
	Upstream  Class = "upstream"
	Config    Class = "config"
	Lifecycle Class = "lifecycle"
)

var Classes = []Class{Access, Security, Upstream, Config, Lifecycle}

func DefaultLevel(class Class) slog.Level {
	switch class {
	case Security, Upstream:
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

// Audit classes (access, security) cannot be set above their default level.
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

type Options struct {
	Text bool // human-readable text instead of JSON
	// nil keeps each class's default.
	Level       *slog.Level
	ClassLevels map[Class]slog.Level
	// nil means time.Now.
	Now func() time.Time
	// Masked in every line; nil masks none.
	Secrets *redact.Set
}

// LevelsFromEnvironment reads LOG_LEVEL (else fileLevel) and LOG_LEVEL_<CLASS>.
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

// Logger is safe for concurrent use.
type Logger struct {
	writeMutex sync.Mutex // held only while a finished line is written
	output     io.Writer
	text       bool
	levels     map[Class]slog.Level // fixed after New, lookup only
	now        func() time.Time
	secrets    *redact.Set // fixed after New
	failed     atomic.Bool
	suppressor suppressor
}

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

// One handler per line keeps formatting outside any lock.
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

func (logger *Logger) Enabled(class Class, level slog.Level) bool {
	return level >= logger.levels[class]
}

// Healthy reports whether the last write succeeded; the proxy forwards only then.
func (logger *Logger) Healthy() bool { return !logger.failed.Load() }

var ErrorWrite = errors.New("log write failed")

func (logger *Logger) Log(class Class, level slog.Level, event, message string, attributes ...slog.Attr) error {
	if !logger.Enabled(class, level) {
		return nil
	}
	return logger.write(class, level, event, message, attributes)
}

// write formats and redacts without a lock; one Write call per line.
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
	line, tokenHits := redact.MaskTokens(line)
	return line, hits + tokenHits
}

func NewRequestID() string {
	var random [8]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}

// Beyond suppressLimit lines per key and suppressWindow, denials are summarized;
// beyond suppressKeys keys they are counted per group, so the map stays bounded.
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

// AllowDenial counts a denial and reports whether to log it; group and detail
// appear in the summary line.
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

// FlushSuppressed writes the summaries of finished windows; call periodically.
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
