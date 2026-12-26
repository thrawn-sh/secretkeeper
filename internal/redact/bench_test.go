// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// scaleValues returns count deterministic values of start plus length base64url
// characters; with a start they begin alike, as the keys of one vendor do.
func scaleValues(count, length int, start string) []string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	random := rand.New(rand.NewPCG(uint64(count), uint64(length)))
	values := make([]string, 0, count)
	for range count {
		value := []byte(start)
		for range length {
			value = append(value, alphabet[random.IntN(len(alphabet))])
		}
		values = append(values, string(value))
	}
	return values
}

// fullestBucket returns the byte behind start that leads to the most comparisons.
func fullestBucket(values []string, start string) byte {
	counts := [256]int{}
	for _, value := range values {
		counts[value[len(start)]]++
	}
	fullest := 0
	for next, count := range counts {
		if count <= bucketLimit && count > counts[fullest] {
			fullest = next
		}
	}
	return byte(fullest)
}

func scaleSet(values []string) *Set {
	secrets := make([]*secret.Value, 0, len(values))
	for number, value := range values {
		secrets = append(secrets, secret.New(fmt.Sprintf("s%d", number), []byte(value)))
	}
	return NewSet(secrets)
}

// repeatedChunk hands out the same chunk a fixed number of times.
type repeatedChunk struct {
	chunk     []byte
	remaining int
}

func (source *repeatedChunk) Read(buffer []byte) (int, error) {
	if source.remaining == 0 {
		return 0, io.EOF
	}
	source.remaining--
	return copy(buffer, source.chunk), nil
}

func (source *repeatedChunk) Close() error { return nil }

// streamEvent is one server-sent event of a model answer.
var streamEvent = []byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"The quick brown fox jumps over the lazy dog and keeps going for a while longer.\"}}\n\n")

// jsonBody has no line break, so the reader holds back its window on every read.
func jsonBody(size int) []byte {
	body := make([]byte, 0, size+200)
	for len(body) < size {
		body = append(body, `{"id":"msg_01XFDUDYJgAACzvnptvVoYEL","type":"message","role":"assistant","content":[{"type":"text","text":"Hello, world"}]},`...)
	}
	return body[:size]
}

// BenchmarkScale: masking must not cost more with 1000 secrets than with one
// (bench/README.md).
func BenchmarkScale(benchmark *testing.B) {
	for _, load := range []struct {
		count int
		start string
	}{{1, "sk-test-key01-"}, {10, "sk-test-key01-"}, {100, "sk-test-key01-"}, {1000, "sk-test-key01-"}, {1000, ""}} {
		set := scaleSet(scaleValues(load.count, 95, load.start))
		kind := "alike"
		if load.start == "" {
			kind = "unlike"
		}
		for _, shape := range []struct {
			name  string
			chunk []byte
		}{{"event", streamEvent}, {"body16K", jsonBody(16 << 10)}} {
			benchmark.Run(fmt.Sprintf("secrets=%d/%s/%s", load.count, kind, shape.name), func(benchmark *testing.B) {
				buffer := make([]byte, readSize)
				benchmark.SetBytes(int64(len(shape.chunk)))
				reader := NewReader(&repeatedChunk{chunk: shape.chunk, remaining: benchmark.N}, set, nil)
				benchmark.ResetTimer()
				for {
					if _, readError := reader.Read(buffer); readError != nil {
						break
					}
				}
				_ = reader.Close()
			})
		}
	}
}

// BenchmarkHeaderValue is the cost of the checks on one response header.
func BenchmarkHeaderValue(benchmark *testing.B) {
	for _, count := range []int{1, 1000} {
		set := scaleSet(scaleValues(count, 95, ""))
		benchmark.Run(fmt.Sprintf("secrets=%d", count), func(benchmark *testing.B) {
			benchmark.ReportAllocs()
			for benchmark.Loop() {
				_ = set.ContainsFold("X-Ratelimit-Remaining-Requests")
				_, _ = set.ReplaceString("req_011CSHoEeqs5C35K2UUqR7Fy; path=/; secure")
			}
		})
	}
}

// BenchmarkHostile: texts that begin like a pattern every few bytes and never match.
func BenchmarkHostile(benchmark *testing.B) {
	const size = 16 << 10
	repeated := func(piece string) []byte {
		text := make([]byte, 0, size+len(piece))
		for len(text) < size {
			text = append(text, piece...)
		}
		return text[:size]
	}
	const common = "sk-test-key01-"
	alike := scaleValues(1000, 95, common)
	unlike := scaleValues(1000, 95, "")
	// sixteen secrets that share only a start of one repeated byte: the fullest bucket
	crowded := append(scaleValues(1000-bucketLimit, 95, ""), scaleValues(bucketLimit, 95, "wwww")...)
	for _, shape := range []struct {
		name string
		set  *Set
		text []byte
	}{
		// four bytes that many secrets begin with
		{"start", scaleSet(alike), repeated("sk-t")},
		// everything the secrets share, then the byte with the most comparisons
		{"common", scaleSet(alike), repeated(common + string(fullestBucket(alike, common)))},
		// a secret without its last byte: the longest comparison that fails
		{"nearly", scaleSet(unlike), repeated(unlike[0][:len(unlike[0])-1])},
		// the first four bytes of a secret that shares them with no other
		{"alone", scaleSet(unlike), repeated(unlike[0][:4])},
		// a full bucket at every byte: the most comparisons there can be
		{"bucket", scaleSet(crowded), repeated("w")},
	} {
		benchmark.Run(shape.name, func(benchmark *testing.B) {
			benchmark.SetBytes(size)
			for benchmark.Loop() {
				if _, counts := shape.set.Replace(shape.text); counts != nil {
					benchmark.Fatal("the text matches")
				}
			}
		})
	}
}
