// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"strings"
)

// TokenPrefix starts every agent token: the prefix and 32 random bytes in
// base64url (package auth creates and checks them).
const TokenPrefix = "skp_"

// tokenLikeLength is how many base64url characters behind the prefix make
// a text look like an agent token. It is less than a whole token has, so a
// token that was cut off is treated like a whole one.
const tokenLikeLength = 20

// tokenMarker takes the place of a token-shaped text.
const tokenMarker = TokenPrefix + "[REDACTED]"

// nextToken returns the next part of text at or behind from that is shaped
// like an agent token. Without one, start is -1. Everything that must not
// let a token pass (headers to upstreams, log lines) asks here, so they
// agree on what a token looks like.
func nextToken(text string, from int) (start, end int) {
	for {
		index := strings.Index(text[from:], TokenPrefix)
		if index < 0 {
			return -1, -1
		}
		start = from + index
		end = start + len(TokenPrefix)
		for end < len(text) && isBase64URLCharacter(text[end]) {
			end++
		}
		if end-start-len(TokenPrefix) >= tokenLikeLength {
			return start, end
		}
		from = end
	}
}

func isBase64URLCharacter(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' || character == '-' || character == '_'
}

// ContainsToken reports whether text contains something shaped like an
// agent token.
func ContainsToken(text string) bool {
	start, _ := nextToken(text, 0)
	return start >= 0
}

// MaskTokens replaces everything in line that is shaped like an agent
// token and returns how many places it replaced. Without one it returns
// line itself.
func MaskTokens(line []byte) ([]byte, int) {
	if !bytes.Contains(line, []byte(TokenPrefix)) {
		return line, 0
	}
	text := string(line)
	var output []byte
	masked, copied := 0, 0
	for {
		start, end := nextToken(text, copied)
		if start < 0 {
			break
		}
		output = append(output, text[copied:start]...)
		output = append(output, tokenMarker...)
		masked++
		copied = end
	}
	if masked == 0 {
		return line, 0
	}
	return append(output, text[copied:]...), masked
}
