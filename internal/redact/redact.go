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
	"sync"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

type pattern struct {
	name  string
	bytes []byte
	lower string // lower-case, for ContainsFold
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
		lowerPercentEscapes(url.QueryEscape(value)),
		lowerPercentEscapes(url.PathEscape(value)),
		string(jsonQuoted[1 : len(jsonQuoted)-1]),
		jsonWithoutHTMLEscaping(value),
		// PHP and Java escape "/" in JSON strings.
		strings.ReplaceAll(jsonWithoutHTMLEscaping(value), "/", `\/`),
	}
	variants = append(variants, embeddedBase64(raw)...)
	for _, variant := range variants {
		setBuilder.patterns = append(setBuilder.patterns, pattern{name: name, bytes: []byte(variant)})
	}
}

// minimumEmbeddedLength is the shortest base64 fragment used as a pattern;
// shorter fragments would match unrelated data.
const minimumEmbeddedLength = 12

// embeddedBase64 returns the part of the base64 encoding that depends only
// on the value, for each of the three positions the value can have
// relative to the 3-byte groups of a longer encoded text (for example
// "user:" + value, or a whole header block). The few characters at both
// ends that mix in neighboring bytes are not part of the pattern.
func embeddedBase64(raw []byte) []string {
	var fragments []string
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		for offset := range 3 {
			padded := append(make([]byte, offset), raw...)
			encoded := encoding.EncodeToString(padded)
			start := 0
			if offset > 0 {
				start = 4 // the first group contains the padding bytes
			}
			end := 4 * (len(padded) / 3) // only complete groups
			if end-start >= minimumEmbeddedLength {
				fragments = append(fragments, encoded[start:end])
			}
		}
	}
	return fragments
}

// lowerPercentEscapes writes %2F as %2f: both forms are valid.
func lowerPercentEscapes(escaped string) string {
	var builder strings.Builder
	for index := 0; index < len(escaped); index++ {
		if escaped[index] == '%' && index+2 < len(escaped) {
			builder.WriteByte('%')
			builder.WriteString(strings.ToLower(escaped[index+1 : index+3]))
			index += 2
			continue
		}
		builder.WriteByte(escaped[index])
	}
	return builder.String()
}

// jsonWithoutHTMLEscaping is the JSON string form without the \u003c-style
// escapes of < > & that only Go adds by default.
func jsonWithoutHTMLEscaping(value string) string {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	quoted := strings.TrimSuffix(buffer.String(), "\n")
	return quoted[1 : len(quoted)-1]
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
	for index := range patterns {
		patterns[index].lower = strings.ToLower(string(patterns[index].bytes))
		set.maximumLength = max(set.maximumLength, len(patterns[index].bytes))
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
	readBuffer *[]byte // nil after Close
	pending    []byte
	carry      []byte
	endOfFile  bool
	counts     Counts
	done       func(Counts)
}

// readBuffers are shared by readers; a reader holds one until Close.
var readBuffers = sync.Pool{New: func() any { buffer := make([]byte, 32<<10); return &buffer }}

// NewReader wraps source; done is called once with the match counts at
// EOF or Close.
func NewReader(source io.ReadCloser, set *Set, done func(Counts)) *Reader {
	return &Reader{source: source, set: set, readBuffer: readBuffers.Get().(*[]byte), counts: Counts{}, done: done}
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
		if reader.readBuffer == nil {
			return 0, io.ErrClosedPipe
		}
		readCount, readError := reader.source.Read(*reader.readBuffer)
		if readCount > 0 {
			// pending is drained before the next read, so data may point
			// into the read buffer; only a carry needs a copy.
			data := (*reader.readBuffer)[:readCount]
			if len(reader.carry) > 0 {
				data = append(reader.carry, data...)
			}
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

// Close closes the source and returns the read buffer to the pool.
func (reader *Reader) Close() error {
	reader.finish()
	if reader.readBuffer != nil {
		readBuffers.Put(reader.readBuffer)
		reader.readBuffer, reader.pending = nil, nil
	}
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
		if strings.Contains(lowerValue, candidate.lower) {
			if counts == nil {
				counts = Counts{}
			}
			counts[candidate.name]++
			break
		}
	}
	return counts
}
