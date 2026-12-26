// SPDX-License-Identifier: AGPL-3.0-or-later

// Package redact masks secrets in streams, headers and log lines, in several
// encodings (raw, base64, base64url, hex, URL and JSON escaping).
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
	// Pattern numbers are positions in patterns.
	index         *index
	maximumLength int
	// Held back of an unfinished line: at least the longest pattern minus one byte.
	window int
	// Set when a pattern contains "\n".
	lineBreaks bool
	// The patterns in lower case, built on the first ContainsFold.
	folded     *Set
	foldedOnce sync.Once
}

func NewSet(secrets []*secret.Value) *Set {
	return NewSetWith(secrets, nil)
}

// Extra is a plain value with the name for its marker ("user:password").
type Extra struct {
	Name, Value string
}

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

// Shorter base64 fragments would match unrelated data.
const minimumEmbeddedLength = 12

// embeddedBase64 returns the base64 of the value inside a longer encoded text
// ("user:" + value), for each of its three positions in the 3-byte groups.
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

// Without the <-style escapes of < > & that only Go adds.
func jsonWithoutHTMLEscaping(value string) string {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
	quoted := strings.TrimSuffix(buffer.String(), "\n")
	return quoted[1 : len(quoted)-1]
}

// build: bytes that stand for two names are one pattern under the first name.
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
		patterns[number].marker = []byte(secret.Marker(patterns[number].name))
		texts[number] = patterns[number].bytes
		set.maximumLength = max(set.maximumLength, len(patterns[number].bytes))
		set.lineBreaks = set.lineBreaks || bytes.IndexByte(patterns[number].bytes, '\n') >= 0
	}
	set.window = (set.maximumLength + holdBackStep - 1) / holdBackStep * holdBackStep
	set.index = newIndex(texts)
	return set
}

func (set *Set) Empty() bool { return set == nil || len(set.patterns) == 0 }

// Counts maps secret names to the number of matches.
type Counts map[string]int

func (counts Counts) add(other Counts) {
	for name, count := range other {
		counts[name] += count
	}
}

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

// Replace masks the leftmost match, there the longest pattern, and goes on
// behind it. Without a match it returns data itself.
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

func (set *Set) ReplaceString(value string) (string, Counts) {
	output, counts := set.Replace([]byte(value))
	if counts == nil {
		return value, nil
	}
	return string(output), counts
}

// The window is rounded up, so its size says little about the longest secret.
const holdBackStep = 64

// holdBack returns how many trailing bytes wait for the next read. It depends
// only on line breaks and lengths: following the content would let an agent
// confirm a guess byte by byte from the chunk sizes. No loadable pattern
// contains a line break, so everything up to the last "\n" is final.
func (set *Set) holdBack(data []byte) int {
	// Only the end can be held back: a line break before it changes nothing.
	end := data[len(data)-min(len(data), set.window):]
	if set.lineBreaks {
		return len(end)
	}
	return len(end) - (bytes.LastIndexByte(end, '\n') + 1)
}

// Reader masks a stream. Complete lines pass at once (SSE, NDJSON); see holdBack.
type Reader struct {
	source io.ReadCloser
	set    *Set
	// Held-back bytes first, the source is read behind them; nil after Close.
	buffer []byte
	pooled *[]byte // buffer's entry in readBuffers, nil when it has its own
	// pending goes out next, carry waits for the next read of the source.
	pending   []byte
	carry     []byte
	endOfFile bool
	counts    Counts
	done      func(Counts)
}

const readSize = 32 << 10

// readBuffers are shared by readers; a reader holds one until Close.
var readBuffers = sync.Pool{New: func() any { buffer := make([]byte, readSize); return &buffer }}

// NewReader wraps source; done gets the match counts once, at EOF or Close.
func NewReader(source io.ReadCloser, set *Set, done func(Counts)) *Reader {
	reader := &Reader{source: source, set: set, counts: Counts{}, done: done}
	if set.window > readSize/2 {
		// A very long secret: its window would leave too little room in a pooled buffer.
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
		// pending is drained: only the carry is still needed, it moves to the front.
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

// ContainsFold ignores the case of A to Z; for header names, whose case changes.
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
