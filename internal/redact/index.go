// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"crypto/rand"
	"encoding/binary"
	"slices"
)

// maximumPrefixLength is how many leading bytes of a pattern lead to the
// patterns that begin with them.
const maximumPrefixLength = 4

// bucketLimit is how many patterns may begin with the same bytes before
// they are told apart by the bytes that follow. One secret has at most
// eight patterns with a common start (its plain, URL-escaped and
// JSON-escaped forms), so only bytes that three or more secrets share are
// ever told apart one by one.
const bucketLimit = 16

// compareStep is the size of the pieces in which a text is compared with a
// pattern.
const compareStep = 64

// noPattern is the pattern number for "none".
const noPattern = -1

// index finds the patterns of a set in a text in one pass, in a time that
// does not grow with the number of patterns. Searching pattern by pattern
// costs one pass each, and a set has some fifteen patterns per secret.
//
// A scan has three stages:
//
//   - The filter. The scan keeps the last bytes of the text in a window
//     (prefixLength, at most four) and tests one bit for it: is there a
//     pattern that begins like this? Nearly all positions end here.
//   - The start. A table leads from these first bytes to the patterns that
//     begin with them, a bucket of at most bucketLimit. Where more
//     patterns share a start (the keys of one vendor), nodes tell them
//     apart byte by byte until a bucket is small enough.
//   - The comparison. The text is compared with every pattern of the
//     bucket, the longest first.
//
// What the time of a scan can show about the secrets is bounded by this
// order. An agent that gets its own text returned can find out whether
// some pattern begins with four bytes of its choice, and how far a text
// follows a start that many secrets have in common. Beyond that, a
// comparison is all or nothing over compareStep bytes: it looks at every
// byte of a piece before it decides, so the time never tells how many
// bytes of a guess were right, only that a whole piece was. A matcher that
// moves through the patterns byte by byte (Aho-Corasick) is in a different
// state after every byte that fits, which is the finer signal.
//
// The time is linear in the text for patterns as secrets are: a position
// costs at most the way along a start that many patterns share and
// bucketLimit comparisons of one piece, however many patterns there are
// (BenchmarkHostile has the texts that come close to this). A pattern of
// thousands of bytes that repeats itself, in a text that does the same, is
// compared again at every repetition.
type index struct {
	patterns     [][]byte
	prefixLength int
	prefixMask   uint32
	// filter has one bit for the hashed start of every pattern;
	// filterShift reduces a hash to a bit number.
	filter      []uint64
	filterShift uint32
	nodes       []node
	// starts leads from the first bytes of a pattern to a node, steps from
	// a node and the next byte to a node. Both are tables with open
	// addressing and linear probing, at most half full.
	starts     []startEntry
	startShift uint64
	steps      []stepEntry
	stepShift  uint64
	// multiplier places the entries of both tables. It is random, so that
	// no text can be built to hit long probe sequences.
	multiplier uint64
}

// node is a place behind the start of some patterns: either the bucket of
// the patterns that begin like this, or a branch on the next byte.
type node struct {
	// bucket lists the patterns to compare, the longest first.
	bucket []int
	// branches is set when the patterns here are told apart by the next
	// byte (steps); the bucket is then empty.
	branches bool
	// ending is the pattern that ends exactly at a branching node, or
	// noPattern.
	ending int
}

// startEntry is an entry of the table of starts.
type startEntry struct {
	prefix uint32
	// next is the node plus one; zero marks a free entry.
	next int
}

// stepEntry is an entry of the table of steps.
type stepEntry struct {
	// key is node*256 + the byte, plus one; zero marks a free entry.
	key  int
	next int
}

// filterMultiplier spreads a start over the bits of the filter (Fibonacci
// hashing).
const filterMultiplier = 0x9E3779B1

// The filter has filterShare bits for every start, so that few positions
// of an unrelated text pass it. Its size is a power of two, given as an
// exponent between smallestFilter and largestFilter; a bit number is the
// upper part of a hash of filterHashBits, and the filter is stored in words
// of 64 bits (1 << filterWordShift).
const (
	filterShare     = 32
	smallestFilter  = 13
	largestFilter   = 26
	filterHashBits  = 32
	filterWordShift = 6
	filterWordMask  = 1<<filterWordShift - 1
)

// A table has at least smallestTable entries (as an exponent of two) and
// slotsPerEntry places for every entry, so that a search ends after a few
// steps; a place is the upper part of a product of tableHashBits.
const (
	smallestTable = 4
	slotsPerEntry = 2
	tableHashBits = 64
)

// newIndex builds the index for patterns; the number of a pattern is its
// position in the list. No pattern may be empty or occur twice.
func newIndex(patterns [][]byte) *index {
	built := &index{patterns: patterns, prefixLength: maximumPrefixLength}
	for _, pattern := range patterns {
		built.prefixLength = min(built.prefixLength, len(pattern))
	}
	built.prefixMask = uint32(1)<<(8*built.prefixLength) - 1 // all bits for a length of four
	var random [8]byte
	_, _ = rand.Read(random[:]) // never fails
	built.multiplier = binary.LittleEndian.Uint64(random[:]) | 1

	groups := map[uint32][]int{}
	for number, pattern := range patterns {
		prefix := built.prefixOf(pattern)
		groups[prefix] = append(groups[prefix], number)
	}
	starts := map[uint32]int{}
	steps := map[int]int{}
	for prefix, group := range groups {
		starts[prefix] = built.addNode(group, built.prefixLength, steps)
	}

	exponent := uint32(smallestFilter)
	for 1<<exponent < filterShare*len(groups) && exponent < largestFilter {
		exponent++
	}
	built.filter = make([]uint64, 1<<(exponent-filterWordShift))
	built.filterShift = filterHashBits - exponent
	for prefix := range groups {
		bit := prefix * filterMultiplier >> built.filterShift
		built.filter[bit>>filterWordShift] |= 1 << (bit & filterWordMask)
	}

	exponent = tableExponent(len(starts))
	built.starts = make([]startEntry, 1<<exponent)
	built.startShift = tableHashBits - uint64(exponent)
	for prefix, next := range starts {
		place := uint64(prefix) * built.multiplier >> built.startShift
		for built.starts[place].next != 0 {
			place = (place + 1) & uint64(len(built.starts)-1) // #nosec G115 -- a length is never negative
		}
		built.starts[place] = startEntry{prefix: prefix, next: next + 1}
	}

	exponent = tableExponent(len(steps))
	built.steps = make([]stepEntry, 1<<exponent)
	built.stepShift = tableHashBits - uint64(exponent)
	for key, next := range steps {
		place := uint64(key) * built.multiplier >> built.stepShift // #nosec G115 -- a key is never negative
		for built.steps[place].key != 0 {
			place = (place + 1) & uint64(len(built.steps)-1) // #nosec G115 -- a length is never negative
		}
		built.steps[place] = stepEntry{key: key, next: next}
	}
	return built
}

// tableExponent returns the size of a table for count entries, as an
// exponent of two.
func tableExponent(count int) uint32 {
	exponent := uint32(smallestTable)
	for 1<<exponent < slotsPerEntry*count {
		exponent++
	}
	return exponent
}

// addNode adds the node for the patterns of group, which all begin with
// the same depth bytes, and returns its number. More than bucketLimit
// patterns are told apart by their next byte; what leads there goes into
// steps.
func (index *index) addNode(group []int, depth int, steps map[int]int) int {
	number := len(index.nodes)
	index.nodes = append(index.nodes, node{ending: noPattern})
	if len(group) <= bucketLimit {
		slices.SortFunc(group, func(first, second int) int { return len(index.patterns[second]) - len(index.patterns[first]) })
		index.nodes[number].bucket = group
		return number
	}
	index.nodes[number].branches = true
	behind := map[byte][]int{}
	for _, pattern := range group {
		if len(index.patterns[pattern]) == depth {
			index.nodes[number].ending = pattern
			continue
		}
		next := index.patterns[pattern][depth]
		behind[next] = append(behind[next], pattern)
	}
	for next, members := range behind {
		steps[stepKey(number, next)] = index.addNode(members, depth+1, steps)
	}
	return number
}

// stepKey is the key of the step from node with the byte next.
func stepKey(node int, next byte) int {
	return node<<8 + int(next) + 1
}

// prefixOf returns the first prefixLength bytes of text as the window of
// the scan holds them.
func (index *index) prefixOf(text []byte) uint32 {
	window := uint32(0)
	for _, character := range text[:index.prefixLength] {
		window = window<<8 | uint32(character)
	}
	return window
}

// startOf returns the node of the patterns that begin with prefix.
func (index *index) startOf(prefix uint32) (node int, found bool) {
	place := uint64(prefix) * index.multiplier >> index.startShift
	for {
		candidate := &index.starts[place]
		if candidate.next == 0 {
			return 0, false
		}
		if candidate.prefix == prefix {
			return candidate.next - 1, true
		}
		place = (place + 1) & uint64(len(index.starts)-1) // #nosec G115 -- a length is never negative
	}
}

// stepFrom returns the node behind node for the byte next.
func (index *index) stepFrom(node int, next byte) (behind int, found bool) {
	key := stepKey(node, next)
	place := uint64(key) * index.multiplier >> index.stepShift // #nosec G115 -- a key is never negative
	for {
		candidate := &index.steps[place]
		if candidate.key == 0 {
			return 0, false
		}
		if candidate.key == key {
			return candidate.next, true
		}
		place = (place + 1) & uint64(len(index.steps)-1) // #nosec G115 -- a length is never negative
	}
}

// longestAt returns the longest pattern that text starts with, or
// noPattern; prefix is the start of text as prefixOf returns it.
func (index *index) longestAt(text []byte, prefix uint32) int {
	current, found := index.startOf(prefix)
	if !found {
		return noPattern
	}
	longest := noPattern
	for depth := index.prefixLength; ; depth++ {
		here := &index.nodes[current]
		if !here.branches {
			for _, candidate := range here.bucket {
				if begins(text, index.patterns[candidate]) {
					return candidate
				}
			}
			return longest
		}
		if here.ending != noPattern {
			longest = here.ending
		}
		if depth >= len(text) {
			return longest
		}
		if current, found = index.stepFrom(current, text[depth]); !found {
			return longest
		}
	}
}

// begins reports whether text begins with pattern. It compares pieces of
// compareStep bytes and looks at every byte of a piece before it decides,
// so its time tells at most which piece differs, never which byte.
func begins(text, pattern []byte) bool {
	if len(text) < len(pattern) {
		return false
	}
	for len(pattern) >= compareStep {
		if !sameFullPiece((*[compareStep]byte)(text), (*[compareStep]byte)(pattern)) {
			return false
		}
		text, pattern = text[compareStep:], pattern[compareStep:]
	}
	return samePiece(text[:len(pattern)], pattern)
}

// sameFullPiece reports whether two pieces of compareStep bytes are equal,
// in a time that does not depend on where they differ.
func sameFullPiece(first, second *[compareStep]byte) bool {
	difference := uint64(0)
	for offset := 0; offset < compareStep; offset += 8 {
		difference |= binary.LittleEndian.Uint64(first[offset:]) ^ binary.LittleEndian.Uint64(second[offset:])
	}
	return difference == 0
}

// samePiece is sameFullPiece for two texts of the same length, shorter
// than a full piece.
func samePiece(first, second []byte) bool {
	difference := uint64(0)
	for len(first) >= 8 && len(second) >= 8 {
		difference |= binary.LittleEndian.Uint64(first) ^ binary.LittleEndian.Uint64(second)
		first, second = first[8:], second[8:]
	}
	for position := range min(len(first), len(second)) {
		difference |= uint64(first[position] ^ second[position])
	}
	return difference == 0
}

// next returns the first match in text at or after from: where it starts,
// and the longest pattern that starts there. Without a match, start is -1.
func (index *index) next(text []byte, from int) (start, pattern int) {
	prefixLength := index.prefixLength
	if len(text)-from < prefixLength {
		return -1, noPattern
	}
	window := uint32(0)
	for _, character := range text[from : from+prefixLength-1] {
		window = window<<8 | uint32(character)
	}
	// The shift is below 32 by construction; saying so spares a test in
	// every round of the loop.
	filter, shift, mask := index.filter, index.filterShift&(filterHashBits-1), index.prefixMask
	for end := from + prefixLength - 1; end < len(text); end++ {
		window = (window<<8 | uint32(text[end])) & mask
		bit := window * filterMultiplier >> shift
		if filter[bit>>filterWordShift]&(1<<(bit&filterWordMask)) == 0 {
			continue
		}
		start := end - prefixLength + 1
		if pattern := index.longestAt(text[start:], window); pattern != noPattern {
			return start, pattern
		}
	}
	return -1, noPattern
}
