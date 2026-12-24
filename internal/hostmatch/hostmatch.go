// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hostmatch normalizes host names and matches them against
// patterns with a leading wildcard label ("*." = one label, "**." = one or
// more labels). Matching is label by label, never by substring.
package hostmatch

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Kind is the kind of a pattern, ordered by specificity.
type Kind int

// Pattern kinds; a higher value is more specific.
const (
	Many  Kind = 1 // "**.example.com"
	One   Kind = 2 // "*.example.com"
	Exact Kind = 3 // "api.example.com"
)

var profile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.BidiRule(),
	idna.ValidateLabels(true),
	idna.StrictDomainName(true),
)

// Errors of Normalize and Parse.
var (
	ErrorEmpty            = errors.New("empty host")
	ErrorInvalid          = errors.New("invalid host name")
	ErrorNonCanonicalIP   = errors.New("non-canonical IP address")
	ErrorWildcardPosition = errors.New("wildcard only allowed as the whole first label (\"*.\" or \"**.\")")
	ErrorBareWildcard     = errors.New("wildcard without a domain")
	ErrorPublicSuffix     = errors.New("wildcard directly above a public suffix")
	ErrorWildcardIP       = errors.New("wildcard with an IP address")
)

// Normalize returns the canonical form of a host: lower case, punycode,
// no trailing dot; IPv6 literals in brackets, IPv4 in dotted-quad form.
// Numeric forms other than canonical IPv4 ("127.1", "0x7f.0.0.1") are
// rejected, because resolvers interpret them inconsistently.
func Normalize(host string) (string, error) {
	if host == "" {
		return "", ErrorEmpty
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return "", ErrorInvalid
		}
		address, parseError := netip.ParseAddr(host[1 : len(host)-1])
		if parseError != nil || !address.Is6() || address.Zone() != "" || address.Is4In6() {
			return "", ErrorNonCanonicalIP
		}
		return "[" + address.String() + "]", nil
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.HasSuffix(trimmed, ".") {
		return "", ErrorInvalid
	}
	if address, parseError := netip.ParseAddr(trimmed); parseError == nil {
		if !address.Is4() || address.String() != trimmed {
			return "", ErrorNonCanonicalIP
		}
		return trimmed, nil
	}
	for _, character := range trimmed {
		if character < 0x80 && !isLetterDigitHyphenOrDot(character) {
			return "", ErrorInvalid
		}
	}
	ascii, conversionError := profile.ToASCII(trimmed)
	if conversionError != nil {
		return "", ErrorInvalid
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return "", ErrorInvalid
	}
	labels := strings.Split(ascii, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrorInvalid
		}
	}
	lastLabel := labels[len(labels)-1]
	if allDigits(lastLabel) || strings.HasPrefix(lastLabel, "0x") {
		return "", ErrorNonCanonicalIP
	}
	return ascii, nil
}

func allDigits(text string) bool {
	for _, character := range text {
		if character < '0' || character > '9' {
			return false
		}
	}
	return text != ""
}

// IsIP reports whether a normalized host is an IP literal.
func IsIP(host string) bool {
	_, parseError := netip.ParseAddr(strings.Trim(host, "[]"))
	return parseError == nil
}

// Pattern is a parsed host pattern.
type Pattern struct {
	kind   Kind
	domain string // the host (Exact) or the fixed part after the wildcard
}

// Parse parses and normalizes a pattern.
func Parse(text string) (Pattern, error) {
	var kind Kind
	rest := text
	switch {
	case text == "*" || text == "**":
		return Pattern{}, ErrorBareWildcard
	case strings.HasPrefix(text, "**."):
		kind, rest = Many, text[3:]
	case strings.HasPrefix(text, "*."):
		kind, rest = One, text[2:]
	default:
		kind = Exact
	}
	if strings.Contains(rest, "*") {
		return Pattern{}, ErrorWildcardPosition
	}
	domain, normalizeError := Normalize(rest)
	if normalizeError != nil {
		return Pattern{}, normalizeError
	}
	if kind != Exact {
		if IsIP(domain) {
			return Pattern{}, ErrorWildcardIP
		}
		if publicSuffix, _ := publicsuffix.PublicSuffix(domain); publicSuffix == domain {
			return Pattern{}, ErrorPublicSuffix
		}
	}
	return Pattern{kind: kind, domain: domain}, nil
}

// MustParse is Parse for tests and constants; it panics on error.
func MustParse(text string) Pattern {
	pattern, parseError := Parse(text)
	if parseError != nil {
		panic(parseError)
	}
	return pattern
}

// Kind returns the pattern kind.
func (pattern Pattern) Kind() Kind { return pattern.kind }

// Labels returns the number of fixed labels, the second specificity key.
func (pattern Pattern) Labels() int { return strings.Count(pattern.domain, ".") + 1 }

// String returns the canonical pattern text.
func (pattern Pattern) String() string {
	switch pattern.kind {
	case One:
		return "*." + pattern.domain
	case Many:
		return "**." + pattern.domain
	default:
		return pattern.domain
	}
}

// Match reports whether the normalized host matches the pattern.
func (pattern Pattern) Match(host string) bool {
	if pattern.kind == Exact {
		return host == pattern.domain
	}
	prefix, found := strings.CutSuffix(host, "."+pattern.domain)
	if !found || prefix == "" {
		return false
	}
	if pattern.kind == One {
		return !strings.Contains(prefix, ".")
	}
	return true
}

// Less orders patterns by specificity: it reports whether pattern is less
// specific than other.
func (pattern Pattern) Less(other Pattern) bool {
	if pattern.kind != other.kind {
		return pattern.kind < other.kind
	}
	return pattern.Labels() < other.Labels()
}

// Covers reports whether pattern matches every host that other matches.
// Patterns only match at label boundaries, so two patterns that share a
// host always stand in this relation one way or the other.
func (pattern Pattern) Covers(other Pattern) bool {
	if other.kind == Exact {
		return pattern.Match(other.domain)
	}
	switch pattern.kind {
	case One:
		return other.kind == One && other.domain == pattern.domain
	case Many:
		return other.domain == pattern.domain || strings.HasSuffix(other.domain, "."+pattern.domain)
	default:
		return false
	}
}

// SameSpecificity reports whether neither pattern is more specific.
func (pattern Pattern) SameSpecificity(other Pattern) bool {
	return !pattern.Less(other) && !other.Less(pattern)
}

// isLetterDigitHyphenOrDot reports letters, digits, hyphen and dot.
func isLetterDigitHyphenOrDot(character rune) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' || character == '-' || character == '.'
}
