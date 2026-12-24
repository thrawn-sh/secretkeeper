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
		a, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !a.Is6() || a.Zone() != "" || a.Is4In6() {
			return "", ErrorNonCanonicalIP
		}
		return "[" + a.String() + "]", nil
	}
	h := strings.TrimSuffix(host, ".")
	if h == "" || strings.HasSuffix(h, ".") {
		return "", ErrorInvalid
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if !a.Is4() || a.String() != h {
			return "", ErrorNonCanonicalIP
		}
		return h, nil
	}
	for _, r := range h {
		if r < 0x80 && !ldh(r) {
			return "", ErrorInvalid
		}
	}
	ascii, err := profile.ToASCII(h)
	if err != nil {
		return "", ErrorInvalid
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 {
		return "", ErrorInvalid
	}
	labels := strings.Split(ascii, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", ErrorInvalid
		}
	}
	last := labels[len(labels)-1]
	if allDigits(last) || strings.HasPrefix(last, "0x") {
		return "", ErrorNonCanonicalIP
	}
	return ascii, nil
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// IsIP reports whether a normalized host is an IP literal.
func IsIP(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

// Pattern is a parsed host pattern.
type Pattern struct {
	kind   Kind
	domain string // the host (Exact) or the fixed part after the wildcard
}

// Parse parses and normalizes a pattern.
func Parse(s string) (Pattern, error) {
	var kind Kind
	rest := s
	switch {
	case s == "*" || s == "**":
		return Pattern{}, ErrorBareWildcard
	case strings.HasPrefix(s, "**."):
		kind, rest = Many, s[3:]
	case strings.HasPrefix(s, "*."):
		kind, rest = One, s[2:]
	default:
		kind = Exact
	}
	if strings.Contains(rest, "*") {
		return Pattern{}, ErrorWildcardPosition
	}
	domain, err := Normalize(rest)
	if err != nil {
		return Pattern{}, err
	}
	if kind != Exact {
		if IsIP(domain) {
			return Pattern{}, ErrorWildcardIP
		}
		if ps, _ := publicsuffix.PublicSuffix(domain); ps == domain {
			return Pattern{}, ErrorPublicSuffix
		}
	}
	return Pattern{kind: kind, domain: domain}, nil
}

// MustParse is Parse for tests and constants; it panics on error.
func MustParse(s string) Pattern {
	p, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return p
}

// Kind returns the pattern kind.
func (p Pattern) Kind() Kind { return p.kind }

// Labels returns the number of fixed labels, the second specificity key.
func (p Pattern) Labels() int { return strings.Count(p.domain, ".") + 1 }

// String returns the canonical pattern text.
func (p Pattern) String() string {
	switch p.kind {
	case One:
		return "*." + p.domain
	case Many:
		return "**." + p.domain
	default:
		return p.domain
	}
}

// Match reports whether the normalized host matches the pattern.
func (p Pattern) Match(host string) bool {
	if p.kind == Exact {
		return host == p.domain
	}
	prefix, ok := strings.CutSuffix(host, "."+p.domain)
	if !ok || prefix == "" {
		return false
	}
	if p.kind == One {
		return !strings.Contains(prefix, ".")
	}
	return true
}

// Less orders patterns by specificity: it reports whether p is less
// specific than q.
func (p Pattern) Less(q Pattern) bool {
	if p.kind != q.kind {
		return p.kind < q.kind
	}
	return p.Labels() < q.Labels()
}

// SameSpecificity reports whether neither pattern is more specific.
func (p Pattern) SameSpecificity(q Pattern) bool { return !p.Less(q) && !q.Less(p) }

// ldh reports letters, digits, hyphen and dot.
func ldh(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.'
}
