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
	name string
	b    []byte
}

// Set is an immutable set of patterns.
type Set struct {
	patterns []pattern // longest first
	maxLen   int
}

// Marker returns the replacement text for a secret name.
func Marker(name string) string { return "[REDACTED:" + name + "]" }

// NewSet builds a set from secrets.
func NewSet(secrets []*secret.Value) *Set {
	b := &builder{}
	for _, s := range secrets {
		b.add(s.Name(), s.Reveal())
	}
	return b.build()
}

// Extra is an additional plain value with the name used in its marker,
// e.g. "user:password" of an injected basic auth.
type Extra struct {
	Name, Value string
}

// NewSetWith builds a set from secrets and extra values.
func NewSetWith(secrets []*secret.Value, extras []Extra) *Set {
	b := &builder{}
	for _, s := range secrets {
		b.add(s.Name(), s.Reveal())
	}
	for _, e := range extras {
		b.add(e.Name, e.Value)
	}
	return b.build()
}

type builder struct {
	patterns []pattern
}

func (b *builder) add(name, v string) {
	if v == "" {
		return
	}
	raw := []byte(v)
	js, _ := json.Marshal(v)
	variants := []string{
		v,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		url.QueryEscape(v),
		url.PathEscape(v),
		string(js[1 : len(js)-1]),
	}
	for _, s := range variants {
		b.patterns = append(b.patterns, pattern{name: name, b: []byte(s)})
	}
}

func (b *builder) build() *Set {
	ps := b.patterns
	slices.SortFunc(ps, func(x, y pattern) int {
		if len(x.b) != len(y.b) {
			return len(y.b) - len(x.b)
		}
		if c := strings.Compare(x.name, y.name); c != 0 {
			return c
		}
		return bytes.Compare(x.b, y.b)
	})
	ps = slices.CompactFunc(ps, func(x, y pattern) bool { return bytes.Equal(x.b, y.b) })
	s := &Set{patterns: ps}
	for _, p := range ps {
		s.maxLen = max(s.maxLen, len(p.b))
	}
	return s
}

// Empty reports whether the set has no patterns.
func (s *Set) Empty() bool { return s == nil || len(s.patterns) == 0 }

// Counts maps secret names to the number of matches.
type Counts map[string]int

func (c Counts) add(o Counts) {
	for k, v := range o {
		c[k] += v
	}
}

// Total returns the number of matches.
func (c Counts) Total() int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

// Names returns the secret names with matches, sorted.
func (c Counts) Names() []string {
	out := make([]string, 0, len(c))
	for k := range c {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// next finds the earliest match at or after 0; the longest at that index.
func (s *Set) next(b []byte) (int, *pattern) {
	best := -1
	var bp *pattern
	for i := range s.patterns {
		p := &s.patterns[i]
		limit := len(b)
		if best >= 0 {
			limit = min(len(b), best+len(p.b))
		}
		idx := bytes.Index(b[:limit], p.b)
		if idx >= 0 && (best < 0 || idx < best) {
			best, bp = idx, p
		}
	}
	return best, bp
}

// Replace replaces all matches in b.
func (s *Set) Replace(b []byte) ([]byte, Counts) {
	if s.Empty() {
		return b, nil
	}
	var out []byte
	var counts Counts
	rest := b
	for {
		idx, p := s.next(rest)
		if idx < 0 {
			break
		}
		if counts == nil {
			counts = Counts{}
			out = make([]byte, 0, len(b))
		}
		out = append(out, rest[:idx]...)
		out = append(out, Marker(p.name)...)
		counts[p.name]++
		rest = rest[idx+len(p.b):]
	}
	if counts == nil {
		return b, nil
	}
	return append(out, rest...), counts
}

// ReplaceString is Replace for strings.
func (s *Set) ReplaceString(v string) (string, Counts) {
	out, c := s.Replace([]byte(v))
	if c == nil {
		return v, nil
	}
	return string(out), c
}

// carryLen returns the length of the longest suffix of b that is a proper
// prefix of a pattern: those bytes must wait for the next read.
func (s *Set) carryLen(b []byte) int {
	for n := min(len(b), s.maxLen-1); n > 0; n-- {
		tail := b[len(b)-n:]
		for _, p := range s.patterns {
			if len(p.b) > n && bytes.HasPrefix(p.b, tail) {
				return n
			}
		}
	}
	return 0
}

// Reader masks matches in a stream. Bytes are held back only while they
// could be the start of a match, so streams (SSE) are not delayed.
type Reader struct {
	src     io.ReadCloser
	set     *Set
	buf     []byte
	pending []byte
	carry   []byte
	eof     bool
	counts  Counts
	done    func(Counts)
}

// NewReader wraps src; done is called once with the match counts at EOF
// or Close.
func NewReader(src io.ReadCloser, set *Set, done func(Counts)) *Reader {
	return &Reader{src: src, set: set, buf: make([]byte, 32<<10), counts: Counts{}, done: done}
}

func (r *Reader) finish() {
	if r.done != nil {
		r.done(r.counts)
		r.done = nil
	}
}

// Read implements io.Reader.
func (r *Reader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.eof {
			if len(r.carry) > 0 {
				r.pending, r.carry = r.carry, nil
				break
			}
			r.finish()
			return 0, io.EOF
		}
		n, err := r.src.Read(r.buf)
		if n > 0 {
			data := append(r.carry, r.buf[:n]...)
			out, c := r.set.Replace(data)
			r.counts.add(c)
			k := r.set.carryLen(out)
			r.pending = out[:len(out)-k]
			r.carry = append([]byte(nil), out[len(out)-k:]...)
		}
		if err != nil {
			if err != io.EOF {
				return 0, err
			}
			r.eof = true
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// Close closes the source.
func (r *Reader) Close() error {
	r.finish()
	return r.src.Close()
}

// ContainsFold reports whether s contains a pattern, ignoring case (for
// header names, which are case-insensitive), and returns the names.
func (s *Set) ContainsFold(v string) Counts {
	if s.Empty() {
		return nil
	}
	lv := strings.ToLower(v)
	var c Counts
	for _, p := range s.patterns {
		if strings.Contains(lv, strings.ToLower(string(p.b))) {
			if c == nil {
				c = Counts{}
			}
			c[p.name]++
			break
		}
	}
	return c
}
