// SPDX-License-Identifier: AGPL-3.0-or-later

// Package redact masks secret values in byte streams, headers and log
// lines. Each secret is searched in several encodings (raw, base64,
// base64url, hex, URL and JSON escaping); the longest match wins, and
// matches across read boundaries are found. All patterns are searched in
// one pass (see index).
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
	name   string
	bytes  []byte
	marker []byte // what replaces a match
}

// Set is an immutable set of patterns.
type Set struct {
	patterns []pattern
	// index finds the patterns in a text; the number of a pattern there is
	// its position in patterns.
	index         *index
	maximumLength int
	// window is how much of an unfinished line a Reader holds back: at
	// least one byte less than the longest pattern.
	window int
	// lineBreaks is set when a pattern contains "\n".
	lineBreaks bool
	// folded is the set of the patterns in lower case, built when
	// ContainsFold first asks for it.
	folded     *Set
	foldedOnce sync.Once
}

// Marker returns the replacement text for a secret name.
func Marker(name string) string { return "[REDACTED:" + name + "]" }

// NewSet builds a set from secrets.
func NewSet(secrets []*secret.Value) *Set {
	return NewSetWith(secrets, nil)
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

// build returns the set of the patterns added. Bytes that stand for two
// names (two secrets with one value, or encodings that coincide) are one
// pattern under the name that sorts first.
func (setBuilder *builder) build() *Set {
	patterns := slices.DeleteFunc(setBuilder.patterns, func(candidate pattern) bool { return len(candidate.bytes) == 0 })
	slices.SortFunc(patterns, func(first, second pattern) int {
		if comparison := bytes.Compare(first.bytes, second.bytes); comparison != 0 {
			return comparison
		}
		return strings.Compare(first.name, second.name)
	})
	patterns = slices.CompactFunc(patterns, func(first, second pattern) bool { return bytes.Equal(first.bytes, second.bytes) })
	set := &Set{patterns: patterns}
	texts := make([][]byte, len(patterns))
	for number := range patterns {
		patterns[number].marker = []byte(Marker(patterns[number].name))
		texts[number] = patterns[number].bytes
		set.maximumLength = max(set.maximumLength, len(patterns[number].bytes))
		set.lineBreaks = set.lineBreaks || bytes.IndexByte(patterns[number].bytes, '\n') >= 0
	}
	set.window = (set.maximumLength + holdBackStep - 1) / holdBackStep * holdBackStep
	set.index = newIndex(texts)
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

// Replace replaces all matches in data: from the start, the first place
// where a pattern begins, there the longest pattern, then on behind it.
// Without a match it returns data itself.
func (set *Set) Replace(data []byte) ([]byte, Counts) {
	if set.Empty() {
		return data, nil
	}
	var output []byte
	var counts Counts
	copied := 0 // data up to here is in output
	for {
		start, number := set.index.next(data, copied)
		if start < 0 {
			break
		}
		match := &set.patterns[number]
		if counts == nil {
			counts = Counts{}
			output = make([]byte, 0, len(data))
		}
		output = append(output, data[copied:start]...)
		output = append(output, match.marker...)
		counts[match.name]++
		copied = start + len(match.bytes)
	}
	if counts == nil {
		return data, nil
	}
	return append(output, data[copied:]...), counts
}

// ReplaceString is Replace for strings.
func (set *Set) ReplaceString(value string) (string, Counts) {
	output, counts := set.Replace([]byte(value))
	if counts == nil {
		return value, nil
	}
	return string(output), counts
}

// holdBackStep is what the hold-back window is rounded up to, so that its
// size says little about the length of the longest secret.
const holdBackStep = 64

// holdBack returns how many trailing bytes of data wait for the next read,
// because a match could still begin in them.
//
// The number depends only on line breaks and lengths, never on whether the
// bytes look like the start of a secret. A hold-back that follows the
// content shows in the sizes of the chunks the agent receives, and an agent
// that can get text of its choice returned could confirm a guess byte by
// byte.
//
// No pattern contains a line break (the loader refuses CR and LF in
// secrets, and no encoding adds one), so everything up to the last "\n" is
// final. Of an unfinished last line a fixed window is kept. A set with a
// line break in a pattern (not loadable, but possible through secret.New)
// keeps the window whatever the line breaks.
func (set *Set) holdBack(data []byte) int {
	// Only the end can be held back: a line break before it changes nothing.
	end := data[len(data)-min(len(data), set.window):]
	if set.lineBreaks {
		return len(end)
	}
	return len(end) - (bytes.LastIndexByte(end, '\n') + 1)
}

// Reader masks matches in a stream. Complete lines pass at once, so
// line-based streams (SSE, NDJSON) are not delayed; the end of an
// unfinished line waits for the next read (see holdBack).
type Reader struct {
	source io.ReadCloser
	set    *Set
	// buffer starts with the held-back bytes; the source is read into the
	// rest. It is nil after Close.
	buffer []byte
	pooled *[]byte // buffer's entry in readBuffers, nil when it has its own
	// pending is what Read hands out next, carry what waits for the next
	// read of the source. Both point into buffer, or into the result of a
	// Replace that found a match.
	pending   []byte
	carry     []byte
	endOfFile bool
	counts    Counts
	done      func(Counts)
}

// readSize is the size of a pooled read buffer.
const readSize = 32 << 10

// readBuffers are shared by readers; a reader holds one until Close.
var readBuffers = sync.Pool{New: func() any { buffer := make([]byte, readSize); return &buffer }}

// NewReader wraps source; done is called once with the match counts at
// EOF or Close.
func NewReader(source io.ReadCloser, set *Set, done func(Counts)) *Reader {
	reader := &Reader{source: source, set: set, counts: Counts{}, done: done}
	if set.window > readSize/2 {
		// A very long secret: its window would leave too little room in a
		// pooled buffer.
		reader.buffer = make([]byte, set.window+readSize)
		return reader
	}
	reader.pooled = readBuffers.Get().(*[]byte)
	reader.buffer = *reader.pooled
	return reader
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
		if reader.buffer == nil {
			return 0, io.ErrClosedPipe
		}
		// pending is drained, so nothing in the buffer is needed but the
		// carry: it moves to the front and the source is read behind it.
		held := copy(reader.buffer, reader.carry)
		reader.carry = reader.buffer[:held]
		readCount, readError := reader.source.Read(reader.buffer[held:])
		if readCount > 0 {
			output, counts := reader.set.Replace(reader.buffer[:held+readCount])
			reader.counts.add(counts)
			released := len(output) - reader.set.holdBack(output)
			reader.pending, reader.carry = output[:released], output[released:]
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
	if reader.pooled != nil {
		readBuffers.Put(reader.pooled)
	}
	reader.pooled, reader.buffer, reader.pending, reader.carry = nil, nil, nil, nil
	return reader.source.Close()
}

// ContainsFold reports whether value contains a pattern when the case of
// the letters A to Z is ignored, and returns the name of the first one
// found. It is for header names: they are case-insensitive, and clients
// and servers rewrite their case.
func (set *Set) ContainsFold(value string) Counts {
	if set.Empty() {
		return nil
	}
	set.foldedOnce.Do(func() {
		folding := &builder{}
		for _, candidate := range set.patterns {
			folding.patterns = append(folding.patterns, pattern{name: candidate.name, bytes: foldCase(candidate.bytes)})
		}
		set.folded = folding.build()
	})
	start, number := set.folded.index.next(foldCase(value), 0)
	if start < 0 {
		return nil
	}
	return Counts{set.folded.patterns[number].name: 1}
}

// foldCase returns text with the letters A to Z in lower case.
func foldCase[Text ~string | ~[]byte](text Text) []byte {
	folded := make([]byte, len(text))
	for position := range len(text) {
		character := text[position]
		if character >= 'A' && character <= 'Z' {
			character += 'a' - 'A'
		}
		folded[position] = character
	}
	return folded
}
