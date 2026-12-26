// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"crypto/rand"
	"encoding/binary"
	"slices"
)

// maximumPrefixLength is how many leading bytes the filter and the starts use.
const maximumPrefixLength = 4

// Beyond bucketLimit patterns with one start, the next bytes tell them apart.
const bucketLimit = 16

// compareStep is the piece size of a comparison (see begins).
const compareStep = 64

const noPattern = -1

// index finds all patterns in one pass: a bit filter over the last
// prefixLength bytes, a table from that start to a bucket of patterns, then a
// comparison with each, the longest first.
//
// Timing shows whether a pattern begins with four chosen bytes and how far a
// text follows a start that many secrets share, not how many bytes of a guess
// were right: a comparison reads compareStep bytes before it decides.
type index struct {
	patterns     [][]byte
	prefixLength int
	prefixMask   uint32
	// One bit per hashed start; filterShift reduces a hash to a bit number.
	filter      []uint64
	filterShift uint32
	nodes       []node
	// starts: first bytes to node; steps: node and next byte to node. Both use
	// open addressing with linear probing, at most half full.
	starts     []startEntry
	startShift uint64
	steps      []stepEntry
	stepShift  uint64
	// Random, so that no text can be built to hit long probe sequences.
	multiplier uint64
}

// node is either a bucket of patterns or a branch on the next byte.
type node struct {
	// Patterns to compare, the longest first.
	bucket []int
	// Set when the next byte tells the patterns apart; bucket is then empty.
	branches bool
	// The pattern that ends exactly at a branching node, or noPattern.
	ending int
}

type startEntry struct {
	prefix uint32
	// Node plus one; zero marks a free entry.
	next int
}

type stepEntry struct {
	// node*256 + byte, plus one; zero marks a free entry.
	key  int
	next int
}

// Fibonacci hashing.
const filterMultiplier = 0x9E3779B1

// The filter has filterShare bits per start; sizes are exponents of two.
const (
	filterShare     = 32
	smallestFilter  = 13
	largestFilter   = 26
	filterHashBits  = 32
	filterWordShift = 6
	filterWordMask  = 1<<filterWordShift - 1
)

// A table has slotsPerEntry places per entry, so a search ends after few steps.
const (
	smallestTable = 4
	slotsPerEntry = 2
	tableHashBits = 64
)

// newIndex numbers patterns by position; none may be empty or occur twice.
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

// tableExponent returns the table size for count entries as an exponent of two.
func tableExponent(count int) uint32 {
	exponent := uint32(smallestTable)
	for 1<<exponent < slotsPerEntry*count {
		exponent++
	}
	return exponent
}

// addNode adds the node for patterns that share their first depth bytes.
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

func stepKey(node int, next byte) int {
	return node<<8 + int(next) + 1
}

// prefixOf returns the start of text as the scan window holds it.
func (index *index) prefixOf(text []byte) uint32 {
	window := uint32(0)
	for _, character := range text[:index.prefixLength] {
		window = window<<8 | uint32(character)
	}
	return window
}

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

// longestAt returns the longest pattern text starts with, or noPattern.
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

// begins compares in pieces of compareStep bytes: its time tells which piece
// differs, never which byte.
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

// sameFullPiece takes the same time wherever the pieces differ.
func sameFullPiece(first, second *[compareStep]byte) bool {
	difference := uint64(0)
	for offset := 0; offset < compareStep; offset += 8 {
		difference |= binary.LittleEndian.Uint64(first[offset:]) ^ binary.LittleEndian.Uint64(second[offset:])
	}
	return difference == 0
}

// samePiece is sameFullPiece for equal lengths below compareStep.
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

// next returns the first match at or after from; start is -1 without one.
func (index *index) next(text []byte, from int) (start, pattern int) {
	prefixLength := index.prefixLength
	if len(text)-from < prefixLength {
		return -1, noPattern
	}
	window := uint32(0)
	for _, character := range text[from : from+prefixLength-1] {
		window = window<<8 | uint32(character)
	}
	// The mask spares a shift-range test in every round of the loop.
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
