// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

const canary = "cAnArY-9x/Z+q=2"

func set() *Set {
	return NewSetWith([]*secret.Value{secret.New("api", []byte(canary))}, []Extra{{Name: "api", Value: "user:" + canary}})
}

func TestVariants(t *testing.T) {
	s := set()
	raw := []byte(canary)
	for _, v := range []string{
		canary,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		"cAnArY-9x%2FZ%2Bq%3D2",
		base64.StdEncoding.EncodeToString([]byte("user:" + canary)),
	} {
		in := "before " + v + " after"
		out, c := s.ReplaceString(in)
		if out != "before [REDACTED:api] after" || c["api"] != 1 {
			t.Errorf("variant %q: %q %v", v, out, c)
		}
	}
	if out, c := s.ReplaceString("nothing here"); out != "nothing here" || c != nil {
		t.Errorf("no match: %q %v", out, c)
	}
}

func TestLongestFirst(t *testing.T) {
	s := NewSet([]*secret.Value{secret.New("short", []byte("abcdefgh")), secret.New("long", []byte("abcdefghijkl"))})
	out, _ := s.ReplaceString("x abcdefghijkl y abcdefgh z")
	if out != "x [REDACTED:long] y [REDACTED:short] z" {
		t.Fatal(out)
	}
}

func readAll(t *testing.T, s *Set, src io.Reader) (string, Counts) {
	t.Helper()
	var got Counts
	r := NewReader(io.NopCloser(src), s, func(c Counts) { got = c })
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	return string(b), got
}

func TestReaderAcrossBoundaries(t *testing.T) {
	s := set()
	in := strings.Repeat("data: hello world\n\n", 50) + canary + strings.Repeat("x", 1000) + hex.EncodeToString([]byte(canary)) + "tail"
	want, _ := s.ReplaceString(in)
	for _, src := range []io.Reader{
		strings.NewReader(in),
		iotest.OneByteReader(strings.NewReader(in)),
		iotest.HalfReader(strings.NewReader(in)),
		iotest.DataErrReader(strings.NewReader(in)),
	} {
		got, c := readAll(t, s, src)
		if got != want || c["api"] != 2 {
			t.Fatalf("got %d bytes, counts %v", len(got), c)
		}
	}
}

func TestReaderRandomChunks(t *testing.T) {
	s := set()
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 200 {
		var b bytes.Buffer
		for range 20 {
			switch rng.IntN(4) {
			case 0:
				b.WriteString(canary)
			case 1:
				b.WriteString(canary[:rng.IntN(len(canary))])
			default:
				b.WriteString(strings.Repeat("y", rng.IntN(40)))
			}
		}
		in := b.String()
		want, _ := s.ReplaceString(in)
		got, _ := readAll(t, s, &chunked{data: []byte(in), rng: rng})
		if got != want {
			t.Fatalf("case %d:\n in %q\ngot %q\nwant %q", i, in, got, want)
		}
		if strings.Contains(got, canary) {
			t.Fatalf("leak in case %d", i)
		}
	}
}

type chunked struct {
	data []byte
	rng  *rand.Rand
}

func (c *chunked) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), 1+c.rng.IntN(7), len(c.data))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestReaderDoesNotHoldCompleteLines(t *testing.T) {
	// An SSE event must come out of the reader as soon as it is read.
	s := set()
	pr, pw := io.Pipe()
	r := NewReader(pr, s, nil)
	go func() { _, _ = pw.Write([]byte("data: {\"x\":1}\n\n")) }()
	buf := make([]byte, 100)
	n, err := r.Read(buf)
	if err != nil || string(buf[:n]) != "data: {\"x\":1}\n\n" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	_ = pw.Close()
}

func FuzzReader(f *testing.F) {
	f.Add([]byte("abc"+canary+"def"), uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, step uint8) {
		s := set()
		want, _ := s.Replace(data)
		st := int(step%16) + 1
		got, _ := readAll(t, s, &fixed{data: data, step: st})
		if got != string(want) {
			t.Fatalf("mismatch")
		}
	})
}

type fixed struct {
	data []byte
	step int
}

func (f *fixed) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), f.step, len(f.data))
	copy(p, f.data[:n])
	f.data = f.data[n:]
	return n, nil
}
