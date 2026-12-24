// SPDX-License-Identifier: AGPL-3.0-or-later

// Package redact masks secret values in byte streams, headers and log
// lines. Each secret is searched in several encodings (raw, base64,
// base64url, hex, URL and JSON escaping); the longest match wins, and
// matches across read boundaries are found.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

type pattern struct {
	name  string
	bytes []byte
}

// Set is an immutable set of patterns.
type Set struct {
	patterns      []pattern // longest first
	maximumLength int
}

// Marker returns the replacement text for a secret name.
func Marker(name string) string { return "[REDACTED:" + name + "]" }

// NewSet builds a set from secrets.
func NewSet(secrets []*secret.Value) *Set {
	setBuilder := &builder{}
	for _, secretValue := range secrets {
		setBuilder.add(secretValue.Name(), secretValue.Reveal())
	}
	return setBuilder.build()
}

// Extra is an additional plain value with the name used in its marker,
// e.g. "user:password" of an injected basic auth.
type Extra struct {
	Name, Value string
}

// NewSetWith builds a set from secrets and extra values.
func NewSetWith(secrets []*secret.Value, extras []Extra) *Set {
	setBuilder := &builder{}
	for _, secretValue := range secrets {
		setBuilder.add(secretValue.Name(), secretValue.Reveal())
	}
	for _, extra := range extras {
		setBuilder.add(extra.Name, extra.Value)
	}
	return setBuilder.build()
}

type builder struct {
	patterns []pattern
}

func (setBuilder *builder) add(name, value string) {
	if value == "" {
		return
	}
	raw := []byte(value)
	jsonQuoted, _ := json.Marshal(value)
	variants := []string{
		value,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		url.QueryEscape(value),
		url.PathEscape(value),
		string(jsonQuoted[1 : len(jsonQuoted)-1]),
	}
	for _, variant := range variants {
		setBuilder.patterns = append(setBuilder.patterns, pattern{name: name, bytes: []byte(variant)})
	}
}

func (setBuilder *builder) build() *Set {
	patterns := setBuilder.patterns
	slices.SortFunc(patterns, func(first, second pattern) int {
		if len(first.bytes) != len(second.bytes) {
			return len(second.bytes) - len(first.bytes)
		}
		if comparison := strings.Compare(first.name, second.name); comparison != 0 {
			return comparison
		}
		return bytes.Compare(first.bytes, second.bytes)
	})
	patterns = slices.CompactFunc(patterns, func(first, second pattern) bool { return bytes.Equal(first.bytes, second.bytes) })
	set := &Set{patterns: patterns}
	for _, candidate := range patterns {
		set.maximumLength = max(set.maximumLength, len(candidate.bytes))
	}
	return set
}

// Empty reports whether the set has no patterns.
func (set *Set) Empty() bool { return set == nil || len(set.patterns) == 0 }

// Counts maps secret names to the number of matches.
type Counts map[string]int

func (counts Counts) add(other Counts) {
	for name, count := range other {
		counts[name] += count
	}
}

// Total returns the number of matches.
func (counts Counts) Total() int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

// Names returns the secret names with matches, sorted.
func (counts Counts) Names() []string {
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// next finds the earliest match at or after 0; the longest at that index.
func (set *Set) next(data []byte) (int, *pattern) {
	bestIndex := -1
	var bestPattern *pattern
	for patternIndex := range set.patterns {
		candidate := &set.patterns[patternIndex]
		limit := len(data)
		if bestIndex >= 0 {
			limit = min(len(data), bestIndex+len(candidate.bytes))
		}
		matchIndex := bytes.Index(data[:limit], candidate.bytes)
		if matchIndex >= 0 && (bestIndex < 0 || matchIndex < bestIndex) {
			bestIndex, bestPattern = matchIndex, candidate
		}
	}
	return bestIndex, bestPattern
}

// Replace replaces all matches in data.
func (set *Set) Replace(data []byte) ([]byte, Counts) {
	if set.Empty() {
		return data, nil
	}
	var output []byte
	var counts Counts
	rest := data
	for {
		matchIndex, match := set.next(rest)
		if matchIndex < 0 {
			break
		}
		if counts == nil {
			counts = Counts{}
			output = make([]byte, 0, len(data))
		}
		output = append(output, rest[:matchIndex]...)
		output = append(output, Marker(match.name)...)
		counts[match.name]++
		rest = rest[matchIndex+len(match.bytes):]
	}
	if counts == nil {
		return data, nil
	}
	return append(output, rest...), counts
}

// ReplaceString is Replace for strings.
func (set *Set) ReplaceString(value string) (string, Counts) {
	output, counts := set.Replace([]byte(value))
	if counts == nil {
		return value, nil
	}
	return string(output), counts
}

// carryLength returns the length of the longest suffix of data that is a
// proper prefix of a pattern: those bytes must wait for the next read.
func (set *Set) carryLength(data []byte) int {
	for length := min(len(data), set.maximumLength-1); length > 0; length-- {
		tail := data[len(data)-length:]
		for _, candidate := range set.patterns {
			if len(candidate.bytes) > length && bytes.HasPrefix(candidate.bytes, tail) {
				return length
			}
		}
	}
	return 0
}

// Reader masks matches in a stream. Bytes are held back only while they
// could be the start of a match, so streams (SSE) are not delayed.
type Reader struct {
	source     io.ReadCloser
	set        *Set
	readBuffer []byte
	pending    []byte
	carry      []byte
	endOfFile  bool
	counts     Counts
	done       func(Counts)
}

// NewReader wraps source; done is called once with the match counts at
// EOF or Close.
func NewReader(source io.ReadCloser, set *Set, done func(Counts)) *Reader {
	return &Reader{source: source, set: set, readBuffer: make([]byte, 32<<10), counts: Counts{}, done: done}
}

func (reader *Reader) finish() {
	if reader.done != nil {
		reader.done(reader.counts)
		reader.done = nil
	}
}

// Read implements io.Reader.
func (reader *Reader) Read(destination []byte) (int, error) {
	for len(reader.pending) == 0 {
		if reader.endOfFile {
			if len(reader.carry) > 0 {
				reader.pending, reader.carry = reader.carry, nil
				break
			}
			reader.finish()
			return 0, io.EOF
		}
		readCount, readError := reader.source.Read(reader.readBuffer)
		if readCount > 0 {
			data := append(reader.carry, reader.readBuffer[:readCount]...)
			output, counts := reader.set.Replace(data)
			reader.counts.add(counts)
			carried := reader.set.carryLength(output)
			reader.pending = output[:len(output)-carried]
			reader.carry = append([]byte(nil), output[len(output)-carried:]...)
		}
		if readError != nil {
			if readError != io.EOF {
				return 0, readError
			}
			reader.endOfFile = true
		}
	}
	copied := copy(destination, reader.pending)
	reader.pending = reader.pending[copied:]
	return copied, nil
}

// Close closes the source.
func (reader *Reader) Close() error {
	reader.finish()
	return reader.source.Close()
}

// ContainsFold reports whether value contains a pattern, ignoring case
// (for header names, which are case-insensitive), and returns the names.
func (set *Set) ContainsFold(value string) Counts {
	if set.Empty() {
		return nil
	}
	lowerValue := strings.ToLower(value)
	var counts Counts
	for _, candidate := range set.patterns {
		if strings.Contains(lowerValue, strings.ToLower(string(candidate.bytes))) {
			if counts == nil {
				counts = Counts{}
			}
			counts[candidate.name]++
			break
		}
	}
	return counts
}
