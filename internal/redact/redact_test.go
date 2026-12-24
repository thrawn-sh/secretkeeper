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
