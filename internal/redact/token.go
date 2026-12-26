// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"strings"
)

// TokenPrefix starts every agent token (see package auth).
const TokenPrefix = "skp_"

// Less than a whole token, so a token that was cut off counts as one.
const tokenLikeLength = 20

const tokenMarker = TokenPrefix + "[REDACTED]"

// nextToken defines what is shaped like a token; start is -1 without one.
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

func ContainsToken(text string) bool {
	start, _ := nextToken(text, 0)
	return start >= 0
}

// MaskTokens returns line itself when nothing is shaped like a token.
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
