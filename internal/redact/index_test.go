// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// rawSet builds a set of the given texts as they are, without the encoded
// variants; names[position] is the name of texts[position].
func rawSet(names, texts []string) *Set {
	setBuilder := &builder{}
	for position, text := range texts {
		setBuilder.patterns = append(setBuilder.patterns, pattern{name: names[position], bytes: []byte(text)})
	}
	return setBuilder.build()
}

// numbered returns the names p0, p1, … for texts.
func numbered(texts []string) []string {
	names := make([]string, len(texts))
	for position := range texts {
		names[position] = fmt.Sprintf("p%d", position)
	}
	return names
}

// referenceReplace is what Replace has to do, written without the index:
// at every position from the start, the longest pattern that begins there
// (the name that sorts first when two have the same bytes), then on behind
// the match.
func referenceReplace(names, texts []string, data []byte) (string, Counts) {
	var output []byte
	counts := Counts{}
	for position := 0; position < len(data); {
		longest := -1
		for number, text := range texts {
			if text == "" || !bytes.HasPrefix(data[position:], []byte(text)) {
				continue
			}
			if longest < 0 || len(text) > len(texts[longest]) || len(text) == len(texts[longest]) && names[number] < names[longest] {
				longest = number
			}
		}
		if longest < 0 {
			output = append(output, data[position])
			position++
			continue
		}
		output = append(output, secret.Marker(names[longest])...)
		counts[names[longest]]++
		position += len(texts[longest])
	}
	return string(output), counts
}

func checkAgainstReference(test *testing.T, names, texts []string, data []byte) {
	test.Helper()
	want, wantCounts := referenceReplace(names, texts, data)
	got, gotCounts := rawSet(names, texts).Replace(bytes.Clone(data))
	if string(got) != want || !maps.Equal(gotCounts, wantCounts) && (len(gotCounts) > 0 || len(wantCounts) > 0) {
		test.Fatalf("patterns %q\ntext %q\n got %q %v\nwant %q %v", texts, data, got, gotCounts, want, wantCounts)
	}
}

func TestIndexCases(test *testing.T) {
	block := "0123456789abcdef"
	for _, testCase := range []struct {
		patterns []string
		text     string
	}{
		// lengths around the prefix of the filter and around a block
		{[]string{"a"}, "banana a"},
		{[]string{"ab"}, "ab cab abab b a"},
		{[]string{"abc"}, "abcabc ab"},
		{[]string{"abcd"}, "abcd abc abcdabcd"},
		{[]string{block[:15]}, "x" + block + block[:15] + block[:14]},
		{[]string{block}, block + "x" + block[:15] + block},
		{[]string{block + "g"}, block + "g" + block + "h" + block},
		{[]string{block + block}, block + block + block + block[:15]},
		{[]string{block + block + "x"}, block + block + "x" + block + block},
		// one pattern is the start of another: the longest that fits wins
		{[]string{block, block + block, block + block + block}, block + block + block + "|" + block + block + "|" + block + "|" + block[:15]},
		{[]string{block[:3], block[:7], block[:15], block, block + block[:1]}, block + block + "|" + block[:8] + "|" + block[:4]},
		{[]string{"abcdefgh", "abcdefghijkl"}, "x abcdefghijkl y abcdefgh z abcdefghijk"},
		// tails behind the same block
		{[]string{block + "a", block + "b", block + "ab", block + "abc"}, block + "abc" + block + "ab" + block + "b" + block + "c"},
		// tails that differ only in zero bytes at the end
		{[]string{"abc", "abc\x00", "abc\x00\x00"}, "abc\x00\x00|abc\x00|abc|ab\x00"},
		{[]string{block + "\x00", block + "\x00\x00", block}, block + "\x00\x00" + block + "\x00x" + block},
		{[]string{"\x00\x00\x00\x00"}, "\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
		// a match begins inside the start of a longer pattern that fails
		{[]string{"abcdefgh", "cdef"}, "abcdefgX abcdefgh"},
		{[]string{"aaaa", "aab"}, "aaab aaaab aaaaab"},
		{[]string{block + block, block[4:] + "zz"}, block + block[:15] + "!" + block + "zz"},
		// matches side by side and at both ends
		{[]string{"abcd"}, "abcdabcdabcd"},
		{[]string{"abcd", "dabc"}, "abcdabcdabc"},
		{[]string{block}, block},
		{[]string{block}, ""},
		{[]string{block}, block[:3]},
		// a pattern shorter than the others sets the length of the filter
		{[]string{"x", block + block}, "x" + block + block + "x" + block},
		{[]string{"xy", "xyz" + block}, "xyz" + block + " xy xyz" + block[:15]},
		// patterns that repeat themselves
		{[]string{strings.Repeat("a", 40)}, strings.Repeat("a", 39) + "b" + strings.Repeat("a", 95)},
		{[]string{strings.Repeat("ab", 20), strings.Repeat("ab", 8)}, strings.Repeat("ab", 70) + "a"},
		// bytes above 0x7f
		{[]string{"\xff\xfe\xfd\xfc\xfb", "k\xc3\xa4se-\xe2\x82\xac"}, "x\xff\xfe\xfd\xfc\xfb\xfak\xc3\xa4se-\xe2\x82\xac"},
	} {
		checkAgainstReference(test, numbered(testCase.patterns), testCase.patterns, []byte(testCase.text))
	}
}

// More patterns with one start than a bucket holds: they are told apart
// byte by byte, and a pattern may end where others go on.
func TestIndexManyWithOneStart(test *testing.T) {
	start := "vendor-key01-"
	texts := []string{start, start[:6], start + "A", start + "AB"}
	for number := range 60 {
		texts = append(texts, fmt.Sprintf("%s%02d-%s", start, number, strings.Repeat(string(rune('a'+number%26)), 10+number)))
	}
	set := rawSet(numbered(texts), texts)
	branching := 0
	for _, place := range set.index.nodes {
		if place.branches {
			branching++
		}
		if len(place.bucket) > bucketLimit {
			test.Errorf("bucket of %d patterns", len(place.bucket))
		}
	}
	if branching == 0 {
		test.Fatal("no node branches: the test does not reach what it is for")
	}
	var data strings.Builder
	for number, text := range texts {
		data.WriteString(text)
		data.WriteString([]string{"", " ", "|", start, start[:8]}[number%5])
		data.WriteString(text[:len(text)-1])
		data.WriteString("~")
	}
	checkAgainstReference(test, numbered(texts), texts, []byte(data.String()))
}

// What the comparison of a secret costs must not show how much of a guess
// was right. That holds while the forms of one secret fit into a bucket:
// they are then compared as a whole, and only what several secrets have in
// common is told apart byte by byte.
func TestIndexBranchesOnlyOnSharedStarts(test *testing.T) {
	// A value with every kind of character that an encoding rewrites: the
	// most patterns one secret can have with a common start.
	value := func(number int) string {
		return fmt.Sprintf("common-start-%d-with/slash+plus space<angle>&and\"quote\\back=%%", number)
	}
	branchDepths := func(secrets ...*secret.Value) (depths []int, largestBucket int) {
		built := NewSet(secrets).index
		depthOf := map[int]int{}
		for _, entry := range built.starts {
			if entry.next != 0 {
				depthOf[entry.next-1] = built.prefixLength
			}
		}
		// A step leads one byte further; nodes are numbered before the
		// nodes behind them, so one pass in this order reaches all.
		behind := map[int][]int{}
		for _, entry := range built.steps {
			if entry.key != 0 {
				behind[(entry.key-1)>>8] = append(behind[(entry.key-1)>>8], entry.next)
			}
		}
		for number, place := range built.nodes {
			largestBucket = max(largestBucket, len(place.bucket))
			for _, next := range behind[number] {
				depthOf[next] = depthOf[number] + 1
			}
			if place.branches {
				depths = append(depths, depthOf[number])
			}
		}
		return depths, largestBucket
	}

	if depths, largest := branchDepths(secret.New("one", []byte(value(1)))); len(depths) != 0 || largest > bucketLimit/2 {
		test.Errorf("one secret: branches at %v, largest bucket %d (a secret must fit a bucket twice)", depths, largest)
	}
	if depths, _ := branchDepths(secret.New("one", []byte(value(1))), secret.New("two", []byte(value(2)))); len(depths) != 0 {
		test.Errorf("two secrets with a common start: branches at %v", depths)
	}
	// Three: told apart, but only as far as they are the same.
	common := len("common-start-")
	depths, _ := branchDepths(secret.New("one", []byte(value(1))), secret.New("two", []byte(value(2))), secret.New("three", []byte(value(3))))
	if len(depths) == 0 {
		test.Fatal("three secrets with a common start are not told apart")
	}
	for _, depth := range depths {
		if depth > common {
			test.Errorf("branch %d bytes into the secrets, which have %d in common", depth, common)
		}
	}
}

func TestBegins(test *testing.T) {
	pattern := []byte(strings.Repeat("0123456789abcdef", 13))[:201]
	for _, length := range []int{1, 7, 8, 9, 63, 64, 65, 127, 128, 129, 201} {
		text := bytes.Clone(pattern[:length])
		if !begins(append(text, "rest"...), pattern[:length]) || !begins(text, pattern[:length]) {
			test.Errorf("length %d: equal texts differ", length)
		}
		if begins(text[:length-1], pattern[:length]) {
			test.Errorf("length %d: a shorter text begins with the pattern", length)
		}
		for position := range length {
			changed := bytes.Clone(text)
			changed[position] ^= 0x20
			if begins(changed, pattern[:length]) {
				test.Errorf("length %d: difference at %d not seen", length, position)
			}
		}
	}
	if !begins([]byte("anything"), nil) {
		test.Error("an empty pattern")
	}
}

// Two secrets with the same value, or two encodings that coincide: the
// marker carries the name that sorts first, whatever the order they were
// added in.
func TestIndexSameBytesTwoNames(test *testing.T) {
	for _, names := range [][]string{{"zebra", "apple"}, {"apple", "zebra"}} {
		set := rawSet(names, []string{"the-same-value", "the-same-value"})
		if output, counts := set.ReplaceString("x the-same-value y"); output != "x [REDACTED:apple] y" || counts["apple"] != 1 || len(counts) != 1 {
			test.Errorf("names %v: %q %v", names, output, counts)
		}
		if len(set.patterns) != 1 {
			test.Errorf("names %v: %d patterns", names, len(set.patterns))
		}
	}
	// An empty pattern never matches (and must not break the filter).
	if output, counts := rawSet([]string{"empty", "full"}, []string{"", "value"}).ReplaceString("a value"); output != "a [REDACTED:full]" || len(counts) != 1 {
		test.Errorf("with an empty pattern: %q %v", output, counts)
	}
	if set := rawSet([]string{"empty"}, []string{""}); !set.Empty() {
		test.Error("a set of an empty pattern is not empty")
	}
}

// randomText returns length bytes from the first letters of the alphabet.
func randomText(random *rand.Rand, letters, length int) string {
	text := make([]byte, length)
	for position := range text {
		if letters == 256 {
			text[position] = byte(random.IntN(256))
			continue
		}
		text[position] = byte('a' + random.IntN(letters))
	}
	return string(text)
}

// A small alphabet makes patterns share starts, blocks and tails, and
// makes texts that nearly match; lengths cluster around the block size.
func TestIndexAgainstReference(test *testing.T) {
	random := rand.New(rand.NewPCG(7, 11))
	lengths := []int{1, 2, 3, 4, 5, 8, 12, 15, 16, 17, 20, 31, 32, 33, 40, 47, 48, 49, 64, 70}
	for round := range 4000 {
		letters := []int{1, 2, 2, 3, 4, 26, 256}[round%7]
		// Most rounds stay below bucketLimit; every fifth has enough
		// patterns with a common start to be told apart byte by byte.
		count := 1 + random.IntN(12)
		if round%5 == 0 {
			count = 20 + random.IntN(60)
		}
		var texts []string
		for range count {
			length := lengths[random.IntN(len(lengths))]
			switch {
			case len(texts) > 0 && random.IntN(3) == 0:
				// starts like an earlier one
				earlier := texts[random.IntN(len(texts))]
				texts = append(texts, earlier[:random.IntN(len(earlier)+1)]+randomText(random, letters, random.IntN(length+1)))
			case len(texts) > 0 && random.IntN(4) == 0:
				// begins inside an earlier one
				earlier := texts[random.IntN(len(texts))]
				texts = append(texts, earlier[random.IntN(len(earlier)+1):]+randomText(random, letters, random.IntN(length+1)))
			default:
				texts = append(texts, randomText(random, letters, length))
			}
		}
		var data strings.Builder
		for range random.IntN(12) {
			chosen := texts[random.IntN(len(texts))]
			switch random.IntN(5) {
			case 0:
				data.WriteString(chosen)
			case 1:
				data.WriteString(chosen[:random.IntN(len(chosen)+1)])
			case 2:
				data.WriteString(chosen[random.IntN(len(chosen)+1):])
			default:
				data.WriteString(randomText(random, letters, random.IntN(30)))
			}
		}
		checkAgainstReference(test, numbered(texts), texts, []byte(data.String()))
	}
}

// The patterns of real secrets (every encoding of each) against the
// reference, with the texts cut at every length: a match must be found as
// soon as it is complete and never before.
func TestIndexVariantsAgainstReference(test *testing.T) {
	secrets := []*secret.Value{
		secret.New("first", []byte("sk-test-0123456789abcdefghijklmnopqrstuvwxyz")),
		secret.New("second", []byte("sk-test-0123456789abcdefghijkl/+=&%\"<>\\ mnop")),
		secret.New("third", []byte("p@ss w/rd+1=2&3")),
	}
	set := NewSetWith(secrets, []Extra{{Name: "basic", Value: "user:p@ss w/rd+1=2&3"}})
	names := make([]string, len(set.patterns))
	texts := make([]string, len(set.patterns))
	for number, candidate := range set.patterns {
		names[number], texts[number] = candidate.name, string(candidate.bytes)
	}
	for _, text := range texts {
		whole := "{\"key\":\"" + text + "\"}\n" + text[:len(text)/2] + " " + text
		for end := range len(whole) + 1 {
			want, _ := referenceReplace(names, texts, []byte(whole[:end]))
			if got, _ := set.ReplaceString(whole[:end]); got != want {
				test.Fatalf("text %q cut at %d:\n got %q\nwant %q", whole, end, got, want)
			}
		}
	}
}

func TestContainsFold(test *testing.T) {
	value := "Abc-123-Secret-Value-xyZ"
	set := NewSetWith([]*secret.Value{secret.New("api", []byte(value)), secret.New("other", []byte("another-secret-value-000"))}, nil)
	for _, name := range []string{
		"X-" + value,
		"x-" + strings.ToLower(value),
		"X-" + strings.ToUpper(value) + "-Suffix",
		"X-Abc-123-Secret-Value-Xyz", // as net/http writes a header name
	} {
		if counts := set.ContainsFold(name); counts["api"] != 1 || len(counts) != 1 {
			test.Errorf("%q: %v", name, counts)
		}
	}
	for _, name := range []string{"", "Content-Type", "X-" + value[:len(value)-1], "X-Abc-123-Secret-Valu\u0113-xyZ"} {
		if counts := set.ContainsFold(name); counts != nil {
			test.Errorf("%q: %v", name, counts)
		}
	}
	// Replace stays exact about case.
	if output, counts := set.ReplaceString(strings.ToLower(value)); counts != nil {
		test.Errorf("lower case replaced: %q", output)
	}
	// Only the letters A to Z are folded: other bytes must be equal.
	bytesSet := rawSet([]string{"binary"}, []string{"K\xc3\x84SE-\xff-value"})
	if counts := bytesSet.ContainsFold("x-k\xc3\x84se-\xff-VALUE"); counts["binary"] != 1 {
		test.Errorf("bytes above 0x7f: %v", counts)
	}
	if counts := bytesSet.ContainsFold("x-k\xc3\xa4se-\xff-value"); counts != nil {
		test.Errorf("a letter outside A to Z was folded: %v", counts)
	}
	if counts := NewSet(nil).ContainsFold("anything"); counts != nil {
		test.Errorf("empty set: %v", counts)
	}
}

// The work of a scan must not grow with the number of patterns: every
// position costs one test of the filter, and the few that pass cost a
// lookup per block. Counted, not timed.
func TestIndexFilterStaysSparse(test *testing.T) {
	random := rand.New(rand.NewPCG(3, 5))
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	word := func(length int) string {
		text := make([]byte, length)
		for position := range text {
			text[position] = alphabet[random.IntN(len(alphabet))]
		}
		return string(text)
	}
	text := []byte(word(1 << 16))
	for _, count := range []int{1, 100, 20000} {
		texts := make([]string, count)
		for position := range texts {
			texts[position] = word(60)
		}
		built := rawSet(numbered(texts), texts).index
		passed := 0
		for start := 0; start+built.prefixLength <= len(text); start++ {
			bit := built.prefixOf(text[start:]) * filterMultiplier >> built.filterShift
			if built.filter[bit>>filterWordShift]&(1<<(bit&filterWordMask)) != 0 {
				passed++
			}
		}
		// filterShare bits per prefix: about one position in 32 passes by
		// chance, far fewer for a small set.
		if limit := len(text) / 16; passed > limit {
			test.Errorf("%d patterns: %d of %d positions pass the filter, more than %d", count, passed, len(text), limit)
		}
	}
}

func FuzzIndex(fuzzTarget *testing.F) {
	block := "0123456789abcdef"
	fuzzTarget.Add([]byte("abcd\x00abcdefgh\x00"+block+"\x00"+block+"xyz"), []byte("xx abcdefgh "+block+"xyz abcd"))
	fuzzTarget.Add([]byte("a\x00aa\x00aaaa\x00"+strings.Repeat("a", 33)), []byte(strings.Repeat("a", 70)+"b"+strings.Repeat("a", 5)))
	fuzzTarget.Add([]byte(canary+"\x00user:"+canary), []byte("before "+canary+" user:"+canary[:9]))
	fuzzTarget.Fuzz(func(test *testing.T, material, data []byte) {
		var texts []string
		for _, part := range bytes.Split(material, []byte{0}) {
			if len(part) > 0 && len(texts) < 64 {
				texts = append(texts, string(part))
			}
		}
		if len(texts) == 0 {
			return
		}
		checkAgainstReference(test, numbered(texts), texts, data)
	})
}
