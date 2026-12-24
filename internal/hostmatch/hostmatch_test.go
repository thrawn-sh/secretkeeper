// SPDX-License-Identifier: AGPL-3.0-or-later

package hostmatch

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		in   string
		want string
		err  error
	}{
		{"API.Example.COM", "api.example.com", nil},
		{"example.com.", "example.com", nil},
		{"example.com..", "", ErrorInvalid},
		{"bücher.example", "xn--bcher-kva.example", nil},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", nil},
		{"10.0.0.1", "10.0.0.1", nil},
		{"127.1", "", ErrorNonCanonicalIP},
		{"0x7f.0.0.1", "", ErrorNonCanonicalIP},
		{"2130706433", "", ErrorNonCanonicalIP},
		{"010.0.0.1", "", ErrorNonCanonicalIP},
		{"[::1]", "[::1]", nil},
		{"[0:0::1]", "[::1]", nil},
		{"[::ffff:10.0.0.1]", "", ErrorNonCanonicalIP},
		{"[fe80::1%eth0]", "", ErrorNonCanonicalIP},
		{"[::1", "", ErrorInvalid},
		{"", "", ErrorEmpty},
		{".", "", ErrorInvalid},
		{"a..b", "", ErrorInvalid},
		{"-a.example.com", "", ErrorInvalid},
		{"a_b.example.com", "", ErrorInvalid},
		{"a b.example.com", "", ErrorInvalid},
		{"api.github.com@evil.com", "", ErrorInvalid},
		{"evil.com\\api.github.com", "", ErrorInvalid},
		{"evil.com%2f", "", ErrorInvalid},
		{strings.Repeat("a", 64) + ".com", "", ErrorInvalid},
	}
	for _, tt := range tests {
		got, err := Normalize(tt.in)
		if !errors.Is(err, tt.err) || got != tt.want {
			t.Errorf("Normalize(%q) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.err)
		}
	}
}

func TestParse(t *testing.T) {
	ok := []struct{ in, want string }{
		{"api.example.com", "api.example.com"},
		{"*.Example.com", "*.example.com"},
		{"**.example.com.", "**.example.com"},
		{"*.example.co.uk", "*.example.co.uk"},
		{"10.0.0.1", "10.0.0.1"},
		{"*.example.internal", "*.example.internal"},
	}
	for _, tt := range ok {
		p, err := Parse(tt.in)
		if err != nil || p.String() != tt.want {
			t.Errorf("Parse(%q) = %q, %v; want %q", tt.in, p, err, tt.want)
		}
	}
	bad := []struct {
		in  string
		err error
	}{
		{"*", ErrorBareWildcard},
		{"**", ErrorBareWildcard},
		{"foo*.example.com", ErrorWildcardPosition},
		{"api.*.example.com", ErrorWildcardPosition},
		{"example.*", ErrorWildcardPosition},
		{"*example.com", ErrorWildcardPosition},
		{"***.example.com", ErrorWildcardPosition},
		{"*.*.example.com", ErrorWildcardPosition},
		{"*.com", ErrorPublicSuffix},
		{"**.co.uk", ErrorPublicSuffix},
		{"*.github.io", ErrorPublicSuffix},
		{"*.10.0.0.1", ErrorWildcardIP},
		{"*.[::1]", ErrorWildcardIP},
	}
	for _, tt := range bad {
		if _, err := Parse(tt.in); !errors.Is(err, tt.err) {
			t.Errorf("Parse(%q) err = %v; want %v", tt.in, err, tt.err)
		}
	}
}

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"api.example.com", "api.example.com", true},
		{"api.example.com", "x.api.example.com", false},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "evilexample.com", false},
		{"*.example.com", "api.example.com.evil.com", false},
		{"**.example.com", "api.example.com", true},
		{"**.example.com", "a.b.example.com", true},
		{"**.example.com", "example.com", false},
		{"**.example.com", "evilexample.com", false},
		{"**.example.com", "xexample.com", false},
	}
	for _, tt := range tests {
		if got := MustParse(tt.pattern).Match(tt.host); got != tt.want {
			t.Errorf("%q.Match(%q) = %v", tt.pattern, tt.host, got)
		}
	}
}

func TestSpecificity(t *testing.T) {
	order := []string{"**.example.com", "**.git.example.com", "*.example.com", "*.git.example.com", "git.example.com"}
	for i := 1; i < len(order); i++ {
		a, b := MustParse(order[i-1]), MustParse(order[i])
		if !a.Less(b) || b.Less(a) {
			t.Errorf("%s should be less specific than %s", a, b)
		}
	}
	if !MustParse("*.a.com").SameSpecificity(MustParse("*.b.com")) {
		t.Error("same kind and labels should tie")
	}
}

// referenceMatch is a deliberately simple implementation for fuzzing.
func referenceMatch(pattern, host string) bool {
	pl := strings.Split(pattern, ".")
	hl := strings.Split(host, ".")
	switch pl[0] {
	case "*":
		if len(hl) != len(pl) {
			return false
		}
		return strings.Join(hl[1:], ".") == strings.Join(pl[1:], ".")
	case "**":
		if len(hl) < len(pl) {
			return false
		}
		return strings.Join(hl[len(hl)-len(pl)+1:], ".") == strings.Join(pl[1:], ".")
	default:
		return host == pattern
	}
}

func FuzzMatch(f *testing.F) {
	f.Add("*.example.com", "api.example.com")
	f.Add("**.example.com", "a.b.example.com")
	f.Add("example.com", "example.com")
	f.Fuzz(func(t *testing.T, pattern, host string) {
		p, err := Parse(pattern)
		if err != nil {
			return
		}
		h, err := Normalize(host)
		if err != nil {
			return
		}
		if got, want := p.Match(h), referenceMatch(p.String(), h); got != want {
			t.Fatalf("%q.Match(%q) = %v, reference %v", p, h, got, want)
		}
	})
}
