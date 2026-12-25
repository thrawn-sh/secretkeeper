// SPDX-License-Identifier: AGPL-3.0-or-later

// Package secret holds secret values in a type that never prints them.
//
// Every formatting path (fmt verbs, JSON, text marshaling, slog) yields
// "[REDACTED:<name>]". Only Reveal returns the plain value; a test keeps
// Reveal calls confined to the code that injects secrets.
package secret

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

// MaxSize is the largest accepted secret file.
const MaxSize = 64 << 10

// MinimumLength is the length below which the loader refuses a secret
// unless its service accepts short ones. Every response is scanned for
// every secret, and the marker a match leaves tells an agent that a text it
// got returned is a loaded secret: a short or human-chosen value can be
// found by trying, a random one of this length cannot. Short values also
// mask unrelated text.
const MinimumLength = 20

// Value is a named secret. The zero value is empty and unnamed.
type Value struct {
	name  string
	value []byte
}

// New returns a secret with the given name and value.
func New(name string, value []byte) *Value {
	return &Value{name: name, value: bytes.Clone(value)}
}

// Name returns the secret's name; it is not secret.
func (secretValue *Value) Name() string {
	if secretValue == nil {
		return ""
	}
	return secretValue.name
}

// Length returns the length of the value, for the check against
// MinimumLength.
func (secretValue *Value) Length() int {
	if secretValue == nil {
		return 0
	}
	return len(secretValue.value)
}

// Reveal returns the plain value. Only the injecting code may call it.
func (secretValue *Value) Reveal() string {
	if secretValue == nil {
		return ""
	}
	return string(secretValue.value)
}

// Equal reports whether two secrets have the same name and value.
func (secretValue *Value) Equal(other *Value) bool {
	if secretValue == nil || other == nil {
		return secretValue == other
	}
	return secretValue.name == other.name && bytes.Equal(secretValue.value, other.value)
}

// Marker returns the text that stands for the secret with the given name
// wherever its value would have been: in everything a Value prints, and in
// responses and log lines where the value was found.
func Marker(name string) string { return "[REDACTED:" + name + "]" }

func (secretValue *Value) redacted() string { return Marker(secretValue.Name()) }

// String implements fmt.Stringer.
func (secretValue *Value) String() string { return secretValue.redacted() }

// GoString implements fmt.GoStringer.
func (secretValue *Value) GoString() string { return secretValue.redacted() }

// Format implements fmt.Formatter for every verb.
func (secretValue *Value) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, secretValue.redacted())
}

// MarshalJSON implements json.Marshaler.
func (secretValue *Value) MarshalJSON() ([]byte, error) {
	return []byte(`"` + secretValue.redacted() + `"`), nil
}

// MarshalText implements encoding.TextMarshaler.
func (secretValue *Value) MarshalText() ([]byte, error) { return []byte(secretValue.redacted()), nil }

// LogValue implements slog.LogValuer.
func (secretValue *Value) LogValue() slog.Value { return slog.StringValue(secretValue.redacted()) }

// Errors returned by Load and FromEnvironment. They never contain the
// value.
var (
	ErrorTooLarge         = errors.New("secret larger than 64 KiB")
	ErrorEmpty            = errors.New("secret is empty")
	ErrorControlCharacter = errors.New("secret contains CR, LF or NUL")
	ErrorNotSet           = errors.New("environment variable is not set")
)

// FromEnvironment reads a secret from an environment variable, through
// lookupEnvironment (os.LookupEnv outside tests). The same rules as for
// files apply: one trailing line end is removed; CR, LF or NUL elsewhere,
// an empty value or one over MaxSize are errors.
func FromEnvironment(name, variable string, lookupEnvironment func(string) (string, bool)) (*Value, error) {
	text, found := lookupEnvironment(variable)
	if !found {
		return nil, fmt.Errorf("secret %q: %w: %s", name, ErrorNotSet, variable)
	}
	if len(text) > MaxSize {
		return nil, fmt.Errorf("secret %q: %w", name, ErrorTooLarge)
	}
	data := []byte(text)
	defer clear(data)
	return parse(name, data)
}

// Load reads a secret file (symlinks are followed, as podman secrets are
// symlinks). One trailing line end is removed; CR, LF or NUL elsewhere,
// an empty value or a file over MaxSize are errors.
func Load(name, path string) (*Value, error) {
	resolved, resolveError := filepath.EvalSymlinks(path)
	if resolveError != nil {
		return nil, fmt.Errorf("secret %q: %w", name, pathError(resolveError))
	}
	file, openError := os.Open(resolved) // #nosec G304 -- path comes from the operator's config
	if openError != nil {
		return nil, fmt.Errorf("secret %q: %w", name, pathError(openError))
	}
	defer func() { _ = file.Close() }()
	data, readError := io.ReadAll(io.LimitReader(file, MaxSize+1))
	if readError != nil {
		return nil, fmt.Errorf("secret %q: read failed", name)
	}
	defer clear(data)
	if len(data) > MaxSize {
		return nil, fmt.Errorf("secret %q: %w", name, ErrorTooLarge)
	}
	return parse(name, data)
}

func parse(name string, data []byte) (*Value, error) {
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) == 0 {
		return nil, fmt.Errorf("secret %q: %w", name, ErrorEmpty)
	}
	if bytes.ContainsAny(data, "\r\n\x00") {
		return nil, fmt.Errorf("secret %q: %w", name, ErrorControlCharacter)
	}
	return New(name, data), nil
}

// pathError keeps the error kind but drops wrapped details.
func pathError(cause error) error {
	switch {
	case errors.Is(cause, os.ErrNotExist):
		return errors.New("file does not exist")
	case errors.Is(cause, os.ErrPermission):
		return errors.New("file not readable")
	default:
		return errors.New("file cannot be opened")
	}
}
