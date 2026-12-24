// SPDX-License-Identifier: AGPL-3.0-or-later

package hostmatch

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalize(test *testing.T) {
	testCases := []struct {
		input     string
		want      string
		wantError error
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
	for _, testCase := range testCases {
		got, normalizeError := Normalize(testCase.input)
		if !errors.Is(normalizeError, testCase.wantError) || got != testCase.want {
			test.Errorf("Normalize(%q) = %q, %v; want %q, %v", testCase.input, got, normalizeError, testCase.want, testCase.wantError)
		}
	}
}

func TestParse(test *testing.T) {
	valid := []struct{ input, want string }{
		{"api.example.com", "api.example.com"},
		{"*.Example.com", "*.example.com"},
		{"**.example.com.", "**.example.com"},
		{"*.example.co.uk", "*.example.co.uk"},
		{"10.0.0.1", "10.0.0.1"},
		{"*.example.internal", "*.example.internal"},
	}
	for _, testCase := range valid {
		pattern, parseError := Parse(testCase.input)
		if parseError != nil || pattern.String() != testCase.want {
			test.Errorf("Parse(%q) = %q, %v; want %q", testCase.input, pattern, parseError, testCase.want)
		}
	}
	invalid := []struct {
		input     string
		wantError error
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
	for _, testCase := range invalid {
		if _, parseError := Parse(testCase.input); !errors.Is(parseError, testCase.wantError) {
			test.Errorf("Parse(%q) error = %v; want %v", testCase.input, parseError, testCase.wantError)
		}
	}
}

func TestMatch(test *testing.T) {
	testCases := []struct {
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
	for _, testCase := range testCases {
		if got := MustParse(testCase.pattern).Match(testCase.host); got != testCase.want {
			test.Errorf("%q.Match(%q) = %v", testCase.pattern, testCase.host, got)
		}
	}
}

func TestSpecificity(test *testing.T) {
	order := []string{"**.example.com", "**.git.example.com", "*.example.com", "*.git.example.com", "git.example.com"}
	for index := 1; index < len(order); index++ {
		lessSpecific, moreSpecific := MustParse(order[index-1]), MustParse(order[index])
		if !lessSpecific.Less(moreSpecific) || moreSpecific.Less(lessSpecific) {
			test.Errorf("%s should be less specific than %s", lessSpecific, moreSpecific)
		}
	}
	if !MustParse("*.a.com").SameSpecificity(MustParse("*.b.com")) {
		test.Error("same kind and labels should tie")
	}
}

// referenceMatch is a deliberately simple implementation for fuzzing.
func referenceMatch(pattern, host string) bool {
	patternLabels := strings.Split(pattern, ".")
	hostLabels := strings.Split(host, ".")
	switch patternLabels[0] {
	case "*":
		if len(hostLabels) != len(patternLabels) {
			return false
		}
		return strings.Join(hostLabels[1:], ".") == strings.Join(patternLabels[1:], ".")
	case "**":
		if len(hostLabels) < len(patternLabels) {
			return false
		}
		return strings.Join(hostLabels[len(hostLabels)-len(patternLabels)+1:], ".") == strings.Join(patternLabels[1:], ".")
	default:
		return host == pattern
	}
}

func FuzzMatch(fuzzTarget *testing.F) {
	fuzzTarget.Add("*.example.com", "api.example.com")
	fuzzTarget.Add("**.example.com", "a.b.example.com")
	fuzzTarget.Add("example.com", "example.com")
	fuzzTarget.Fuzz(func(test *testing.T, patternText, host string) {
		pattern, parseError := Parse(patternText)
		if parseError != nil {
			return
		}
		normalized, normalizeError := Normalize(host)
		if normalizeError != nil {
			return
		}
		if got, want := pattern.Match(normalized), referenceMatch(pattern.String(), normalized); got != want {
			test.Fatalf("%q.Match(%q) = %v, reference %v", pattern, normalized, got, want)
		}
	})
}

func TestCovers(test *testing.T) {
	testCases := []struct {
		pattern, other string
		want           bool
	}{
		{"**.example.org", "api.example.org", true},
		{"**.example.org", "a.b.example.org", true},
		{"**.example.org", "example.org", false},
		{"**.example.org", "*.example.org", true},
		{"**.example.org", "**.eu.example.org", true},
		{"**.example.org", "*.eu.example.org", true},
		{"**.example.org", "**.example.org", true},
		{"**.example.org", "**.notexample.org", false},
		{"*.example.org", "api.example.org", true},
		{"*.example.org", "a.b.example.org", false},
		{"*.example.org", "**.example.org", false},
		{"*.example.org", "*.eu.example.org", false},
		{"api.example.org", "api.example.org", true},
		{"api.example.org", "*.example.org", false},
	}
	for _, testCase := range testCases {
		if got := MustParse(testCase.pattern).Covers(MustParse(testCase.other)); got != testCase.want {
			test.Errorf("%s covers %s = %v, want %v", testCase.pattern, testCase.other, got, testCase.want)
		}
	}
}
