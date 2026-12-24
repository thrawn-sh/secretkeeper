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

// ShortLen is the length below which a secret gets a load warning: short
// values cause false positives when responses are redacted.
const ShortLen = 8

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
func (v *Value) Name() string {
	if v == nil {
		return ""
	}
	return v.name
}

// Length returns the length of the value; it is used for warnings only.
func (v *Value) Length() int {
	if v == nil {
		return 0
	}
	return len(v.value)
}

// Reveal returns the plain value. Only the injecting code may call it.
func (v *Value) Reveal() string {
	if v == nil {
		return ""
	}
	return string(v.value)
}

// Equal reports whether two secrets have the same name and value.
func (v *Value) Equal(o *Value) bool {
	if v == nil || o == nil {
		return v == o
	}
	return v.name == o.name && bytes.Equal(v.value, o.value)
}

func (v *Value) redacted() string { return "[REDACTED:" + v.Name() + "]" }

// String implements fmt.Stringer.
func (v *Value) String() string { return v.redacted() }

// GoString implements fmt.GoStringer.
func (v *Value) GoString() string { return v.redacted() }

// Format implements fmt.Formatter for every verb.
func (v *Value) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.redacted()) }

// MarshalJSON implements json.Marshaler.
func (v *Value) MarshalJSON() ([]byte, error) { return []byte(`"` + v.redacted() + `"`), nil }

// MarshalText implements encoding.TextMarshaler.
func (v *Value) MarshalText() ([]byte, error) { return []byte(v.redacted()), nil }

// LogValue implements slog.LogValuer.
func (v *Value) LogValue() slog.Value { return slog.StringValue(v.redacted()) }

// Errors returned by Load. They never contain the value.
var (
	ErrorTooLarge         = errors.New("secret file larger than 64 KiB")
	ErrorEmpty            = errors.New("secret file is empty")
	ErrorControlCharacter = errors.New("secret contains CR, LF or NUL")
)

// Load reads a secret file (symlinks are followed, as podman secrets are
// symlinks). One trailing line end is removed; CR, LF or NUL elsewhere,
// an empty value or a file over MaxSize are errors.
func Load(name, path string) (*Value, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, fmt.Errorf("secret %q: %w", name, pathError(err))
	}
	f, err := os.Open(resolved) // #nosec G304 -- path comes from the operator's config
	if err != nil {
		return nil, fmt.Errorf("secret %q: %w", name, pathError(err))
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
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
func pathError(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errors.New("file does not exist")
	case errors.Is(err, os.ErrPermission):
		return errors.New("file not readable")
	default:
		return errors.New("file cannot be opened")
	}
}
