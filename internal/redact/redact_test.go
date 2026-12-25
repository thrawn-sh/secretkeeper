// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

const canary = "cAnArY-9x/Z+q=2"

func canarySet() *Set {
	return NewSetWith([]*secret.Value{secret.New("api", []byte(canary))}, []Extra{{Name: "api", Value: "user:" + canary}})
}

func TestVariants(test *testing.T) {
	set := canarySet()
	raw := []byte(canary)
	for _, variant := range []string{
		canary,
		base64.StdEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		"cAnArY-9x%2FZ%2Bq%3D2",
		"cAnArY-9x%2fZ%2bq%3d2",
		`cAnArY-9x\/Z+q=2`,
		base64.StdEncoding.EncodeToString([]byte("user:" + canary)),
	} {
		input := "before " + variant + " after"
		output, counts := set.ReplaceString(input)
		if output != "before [REDACTED:api] after" || counts["api"] != 1 {
			test.Errorf("variant %q: %q %v", variant, output, counts)
		}
	}
	if output, counts := set.ReplaceString("nothing here"); output != "nothing here" || counts != nil {
		test.Errorf("no match: %q %v", output, counts)
	}
}

func TestEmbeddedBase64(test *testing.T) {
	set := NewSet([]*secret.Value{secret.New("api", []byte("embedded-secret-value-123"))})
	for _, prefix := range []string{"", "x", "xy", "Authorization: token ", "some header block\r\n"} {
		encoded := base64.StdEncoding.EncodeToString([]byte(prefix + "embedded-secret-value-123" + "\r\nmore"))
		output, counts := set.ReplaceString(encoded)
		if counts["api"] == 0 {
			test.Errorf("prefix %q: not found in %q", prefix, encoded)
		}
		// What is left must not decode to more than a few bytes of the value.
		if strings.Contains(output, base64.StdEncoding.EncodeToString([]byte("secret"))[:6]) {
			test.Errorf("prefix %q: middle of the value left in %q", prefix, output)
		}
	}
}

func TestLongestFirst(test *testing.T) {
	set := NewSet([]*secret.Value{secret.New("short", []byte("abcdefgh")), secret.New("long", []byte("abcdefghijkl"))})
	output, _ := set.ReplaceString("x abcdefghijkl y abcdefgh z")
	if output != "x [REDACTED:long] y [REDACTED:short] z" {
		test.Fatal(output)
	}
}

func readAll(test *testing.T, set *Set, source io.Reader) (string, Counts) {
	test.Helper()
	var reported Counts
	reader := NewReader(io.NopCloser(source), set, func(counts Counts) { reported = counts })
	data, readError := io.ReadAll(reader)
	if readError != nil {
		test.Fatal(readError)
	}
	_ = reader.Close()
	return string(data), reported
}

func TestReaderAcrossBoundaries(test *testing.T) {
	set := canarySet()
	input := strings.Repeat("data: hello world\n\n", 50) + canary + strings.Repeat("x", 1000) + hex.EncodeToString([]byte(canary)) + "tail"
	want, _ := set.ReplaceString(input)
	for _, source := range []io.Reader{
		strings.NewReader(input),
		iotest.OneByteReader(strings.NewReader(input)),
		iotest.HalfReader(strings.NewReader(input)),
		iotest.DataErrReader(strings.NewReader(input)),
	} {
		got, counts := readAll(test, set, source)
		if got != want || counts["api"] != 2 {
			test.Fatalf("got %d bytes, counts %v", len(got), counts)
		}
	}
}

func TestReaderRandomChunks(test *testing.T) {
	set := canarySet()
	random := rand.New(rand.NewPCG(1, 2))
	for caseIndex := range 200 {
		var builder bytes.Buffer
		for range 20 {
			switch random.IntN(4) {
			case 0:
				builder.WriteString(canary)
			case 1:
				builder.WriteString(canary[:random.IntN(len(canary))])
			default:
				builder.WriteString(strings.Repeat("y", random.IntN(40)))
			}
		}
		input := builder.String()
		want, _ := set.ReplaceString(input)
		got, _ := readAll(test, set, &chunked{data: []byte(input), random: random})
		if got != want {
			test.Fatalf("case %d:\n in %q\ngot %q\nwant %q", caseIndex, input, got, want)
		}
		if strings.Contains(got, canary) {
			test.Fatalf("leak in case %d", caseIndex)
		}
	}
}

type chunked struct {
	data   []byte
	random *rand.Rand
}

func (source *chunked) Read(destination []byte) (int, error) {
	if len(source.data) == 0 {
		return 0, io.EOF
	}
	count := min(len(destination), 1+source.random.IntN(7), len(source.data))
	copy(destination, source.data[:count])
	source.data = source.data[count:]
	return count, nil
}

func TestReaderDoesNotHoldCompleteLines(test *testing.T) {
	// An SSE event must come out of the reader as soon as it is read.
	set := canarySet()
	pipeReader, pipeWriter := io.Pipe()
	reader := NewReader(pipeReader, set, nil)
	go func() { _, _ = pipeWriter.Write([]byte("data: {\"x\":1}\n\n")) }()
	buffer := make([]byte, 100)
	count, readError := reader.Read(buffer)
	if readError != nil || string(buffer[:count]) != "data: {\"x\":1}\n\n" {
		test.Fatalf("%q %v", buffer[:count], readError)
	}
	_ = pipeWriter.Close()
}

func FuzzReader(fuzzTarget *testing.F) {
	fuzzTarget.Add([]byte("abc"+canary+"def"), uint8(3))
	fuzzTarget.Fuzz(func(test *testing.T, data []byte, step uint8) {
		set := canarySet()
		want, _ := set.Replace(data)
		stepSize := int(step%16) + 1
		got, _ := readAll(test, set, &fixed{data: data, step: stepSize})
		if got != string(want) {
			test.Fatalf("mismatch")
		}
	})
}

type fixed struct {
	data []byte
	step int
}

func (source *fixed) Read(destination []byte) (int, error) {
	if len(source.data) == 0 {
		return 0, io.EOF
	}
	count := min(len(destination), source.step, len(source.data))
	copy(destination, source.data[:count])
	source.data = source.data[count:]
	return count, nil
}

// readSizes returns the size of every read a reader delivers when its
// source hands over the given chunks one by one.
func readSizes(test *testing.T, set *Set, chunks ...string) []int {
	test.Helper()
	pipeReader, pipeWriter := io.Pipe()
	go func() {
		for _, chunk := range chunks {
			_, _ = pipeWriter.Write([]byte(chunk))
		}
		_ = pipeWriter.Close()
	}()
	reader := NewReader(pipeReader, set, nil)
	defer func() { _ = reader.Close() }()
	var sizes []int
	buffer := make([]byte, 1<<16)
	for {
		count, readError := reader.Read(buffer)
		if count > 0 {
			sizes = append(sizes, count)
		}
		if readError != nil {
			if !errors.Is(readError, io.EOF) {
				test.Fatal(readError)
			}
			return sizes
		}
	}
}

// How a body is cut into reads must not show whether its end looks like
// the start of a secret: the agent sees these sizes as HTTP chunks.
func TestHoldBackIgnoresContent(test *testing.T) {
	set := canarySet()
	encoded := hex.EncodeToString([]byte(canary))
	for _, start := range []string{canary[:1], canary[:7], canary[:len(canary)-1], encoded[:9], encoded[:len(encoded)-1]} {
		unrelated := strings.Repeat("~", len(start))
		for _, shape := range [][2]string{
			{"", ""},
			{"line\n", ""},
			{"line\nmore ", ""},
			{strings.Repeat("x", 500), ""},
			{"line\n", "tail\n"},
			{"", " and the rest of the line\n"},
		} {
			withStart := readSizes(test, set, shape[0]+start, shape[1])
			without := readSizes(test, set, shape[0]+unrelated, shape[1])
			if !slices.Equal(withStart, without) {
				test.Errorf("%q + %q: reads of %v when the chunk ends like a secret, %v otherwise", shape[0], shape[1], withStart, without)
			}
		}
	}
}

func TestHoldBack(test *testing.T) {
	set := canarySet()
	if set.window < set.maximumLength-1 || set.window%holdBackStep != 0 {
		test.Fatalf("window %d for patterns up to %d bytes", set.window, set.maximumLength)
	}
	long := strings.Repeat("x", 3*set.window)
	for _, testCase := range []struct {
		data string
		want int
	}{
		{"", 0},
		{"line\n", 0},
		{"data: x\n\n", 0},
		{"line\nrest", 4},
		{"rest", 4},
		{long, set.window},
		{"line\n" + long, set.window},
		{long + "\n", 0},
	} {
		if got := set.holdBack([]byte(testCase.data)); got != testCase.want {
			test.Errorf("holdBack of %d bytes: %d, want %d", len(testCase.data), got, testCase.want)
		}
	}
	if empty := NewSet(nil); empty.holdBack([]byte("rest")) != 0 {
		test.Error("an empty set holds bytes back")
	}
}

// A value with a line break cannot be loaded, but a set built from one
// must still find it across reads.
func TestReaderValueWithLineBreak(test *testing.T) {
	value := "first-half-of-it\nsecond-half-of-it"
	set := NewSet([]*secret.Value{secret.New("api", []byte(value))})
	if !set.lineBreaks {
		test.Fatal("line break in a pattern not noticed")
	}
	input := "before\n" + value + "\nafter"
	for step := 1; step <= len(input); step++ {
		got, counts := readAll(test, set, &fixed{data: []byte(input), step: step})
		if got != "before\n[REDACTED:api]\nafter" || counts["api"] != 1 {
			test.Fatalf("step %d: %q %v", step, got, counts)
		}
	}
}

// A secret longer than half a pooled buffer gets a buffer of its own.
func TestReaderLongValue(test *testing.T) {
	value := strings.Repeat("0123456789abcdef", readSize/16)
	set := NewSet([]*secret.Value{secret.New("long", []byte(value))})
	if set.window <= readSize/2 {
		test.Fatalf("window %d fits a pooled buffer, the test needs a longer value", set.window)
	}
	input := "before " + value + " between " + hex.EncodeToString([]byte(value)) + " after"
	for _, step := range []int{1 << 20, readSize, 4096, 333} {
		got, counts := readAll(test, set, &fixed{data: []byte(input), step: step})
		if got != "before [REDACTED:long] between [REDACTED:long] after" || counts["long"] != 2 {
			test.Fatalf("step %d: %d bytes, %v", step, len(got), counts)
		}
	}
}

// Read after Close returns no data, also when bytes were still held back.
func TestReaderClosed(test *testing.T) {
	reader := NewReader(io.NopCloser(strings.NewReader("no line end")), canarySet(), nil)
	buffer := make([]byte, 4)
	if _, readError := reader.Read(buffer); readError != nil {
		test.Fatal(readError)
	}
	_ = reader.Close()
	if count, readError := reader.Read(make([]byte, 100)); count != 0 || readError == nil {
		test.Fatalf("read after close: %d %v", count, readError)
	}
}
