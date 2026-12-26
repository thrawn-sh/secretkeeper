// SPDX-License-Identifier: AGPL-3.0-or-later

package target

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParseValid(test *testing.T) {
	testCases := []struct {
		requestURI string
		want       Target
	}{
		{"/https/api.anthropic.com/443/v1/messages", Target{
			Scheme: "https", Host: "api.anthropic.com", Port: 443,
			RawPath: "/v1/messages", Path: "/v1/messages", Segments: []string{"v1", "messages"},
		}},
		{"/https/API.Example.com./8443", Target{
			Scheme: "https", Host: "api.example.com", Port: 8443,
			RawPath: "/", Path: "/", Segments: []string{""},
		}},
		{"/https/example.com/443/", Target{
			Scheme: "https", Host: "example.com", Port: 443,
			RawPath: "/", Path: "/", Segments: []string{""},
		}},
		{"/wss/stream.example.com/443/socket?token=x&a=1", Target{
			Scheme: "wss", Host: "stream.example.com", Port: 443,
			RawPath: "/socket", Path: "/socket", Segments: []string{"socket"}, RawQuery: "token=x&a=1",
		}},
		{"/https/gitlab.com/443/api/v4/projects/group%2Fproject/", Target{
			Scheme: "https", Host: "gitlab.com", Port: 443,
			RawPath: "/api/v4/projects/group%2Fproject/", Path: "/api/v4/projects/group/project/",
			Segments: []string{"api", "v4", "projects", "group/project", ""},
		}},
		{"/https/example.com/443/%61dmin", Target{
			Scheme: "https", Host: "example.com", Port: 443,
			RawPath: "/%61dmin", Path: "/admin", Segments: []string{"admin"},
		}},
		{"/https/[::1]/443/x", Target{
			Scheme: "https", Host: "[::1]", Port: 443,
			RawPath: "/x", Path: "/x", Segments: []string{"x"},
		}},
		{"/http/10.0.0.1/65535/x", Target{
			Scheme: "http", Host: "10.0.0.1", Port: 65535,
			RawPath: "/x", Path: "/x", Segments: []string{"x"},
		}},
		{"/https/xn--bcher-kva.example/443/a.b/.well-known", Target{
			Scheme: "https", Host: "xn--bcher-kva.example", Port: 443,
			RawPath: "/a.b/.well-known", Path: "/a.b/.well-known", Segments: []string{"a.b", ".well-known"},
		}},
	}
	for _, testCase := range testCases {
		got, parseError := Parse(testCase.requestURI)
		if parseError != nil {
			test.Errorf("Parse(%q): %v", testCase.requestURI, parseError)
			continue
		}
		if !reflect.DeepEqual(got, testCase.want) {
			test.Errorf("Parse(%q) =\n %+v\nwant\n %+v", testCase.requestURI, got, testCase.want)
		}
	}
}

func TestParseRejects(test *testing.T) {
	testCases := []struct{ requestURI, reason string }{
		{"http://example.com/x", ReasonForm},
		{"*", ReasonForm},
		{"/https/example.com", ReasonForm},
		{"/ftp/example.com/21/x", ReasonScheme},
		{"/HTTPS/example.com/443/x", ReasonScheme},
		{"/https/example.com%2Fevil.com/443/x", ReasonEncodedHost},
		{"/https/%65xample.com/443/x", ReasonEncodedHost},
		{"/https/api.github.com@evil.com/443/x", ReasonUserinfo},
		{"/https/user:pw@evil.com/443/x", ReasonUserinfo},
		{"/https/example.com:443/443/x", ReasonHost},
		{"/https/127.1/443/x", ReasonHost},
		{"/https/a_b.example.com/443/x", ReasonHost},
		{"/https//443/x", ReasonHost},
		{"/https/example.com/0443/x", ReasonPort},
		{"/https/example.com/0/x", ReasonPort},
		{"/https/example.com/65536/x", ReasonPort},
		{"/https/example.com/+443/x", ReasonPort},
		{"/https/example.com//x", ReasonPort},
		{"/https/example.com/443/a/../b", ReasonDotSegment},
		{"/https/example.com/443/a/./b", ReasonDotSegment},
		{"/https/example.com/443/a/%2e%2e/b", ReasonDotSegment},
		{"/https/example.com/443/a/%2E/b", ReasonDotSegment},
		{"/https/example.com/443/a/..%2Fadmin", ReasonDotSegment},
		{"/https/example.com/443/a/..%5Cadmin", ReasonDotSegment},
		{"/https/example.com/443/..", ReasonDotSegment},
		{"/https/example.com/443/v1/..;/admin", ReasonDotSegment},
		{"/https/example.com/443/v1/..;jsessionid=1/admin", ReasonDotSegment},
		{"/https/example.com/443/v1/%2e%2e%3b/admin", ReasonDotSegment},
		{"/https/example.com/443/v1/.;/admin", ReasonDotSegment},
		{"/https/example.com/443/a//b", ReasonEmptySegment},
		{"/https/example.com/443//", ReasonEmptySegment},
		{"/https/example.com/443/a%zz", ReasonEscape},
		{"/https/example.com/443/a%00b", ReasonControl},
		{"/https/example.com/443/a%0d%0ab", ReasonControl},
	}
	for _, testCase := range testCases {
		_, parseError := Parse(testCase.requestURI)
		var targetError *Error
		if !errors.As(parseError, &targetError) || targetError.Reason != testCase.reason {
			test.Errorf("Parse(%q) error = %v, want %s", testCase.requestURI, parseError, testCase.reason)
		}
	}
}

func TestQueryKeys(test *testing.T) {
	got := QueryKeys("b=1&a=2&b=3&c%20d=4&&e")
	want := []string{"a", "b", "c d", "e"}
	if !reflect.DeepEqual(got, want) {
		test.Fatalf("got %v want %v", got, want)
	}
}

// The parts keep their order and spelling; only the key is decoded.
func TestQueryParts(test *testing.T) {
	var got []string
	for key, part := range QueryParts("b=1&A%20b=2&&e&%zz=3&=4") {
		got = append(got, key+" <- "+part)
	}
	want := []string{"b <- b=1", "A b <- A%20b=2", " <- ", "e <- e", "%zz <- %zz=3", " <- =4"}
	if !reflect.DeepEqual(got, want) {
		test.Errorf("got %q, want %q", got, want)
	}
	for range QueryParts("") {
		test.Error("an empty query has no parts")
	}
	// Stopping early is possible.
	for key := range QueryParts("a=1&b=2") {
		if key != "a" {
			test.Errorf("first key %q", key)
		}
		break
	}
}

// A parameter goes behind ";" too; what stays keeps its spelling.
func TestRemoveQuery(test *testing.T) {
	isToken := func(key string) bool { return key == "token" }
	for rawQuery, want := range map[string]string{
		"":                          "",
		"a=1&token=x&b=2":           "a=1&b=2",
		"a=1;token=x&b=2":           "a=1&b=2",
		"a=1;token=x;c=3&b=2":       "a=1;c=3&b=2",
		"a=1;%74oken=x":             "a=1",
		"token=x;a=1&b=2":           "b=2",
		"token;a=1":                 "a=1",
		"token=x":                   "",
		"a=1;;b=2&&c;":              "a=1;;b=2&&c;",
		"a=token;b=token%3Btoken=1": "a=token;b=token%3Btoken=1",
	} {
		if got := RemoveQuery(rawQuery, isToken); got != want {
			test.Errorf("RemoveQuery(%q) = %q, want %q", rawQuery, got, want)
		}
	}
}

// A port has one spelling: decimal, 1 to 65535, no sign, no leading zero.
func TestParsePort(test *testing.T) {
	for text, want := range map[string]int{"1": 1, "80": 80, "443": 443, "65535": 65535} {
		if port, valid := ParsePort(text); !valid || port != want {
			test.Errorf("ParsePort(%q) = %d %v", text, port, valid)
		}
	}
	for _, text := range []string{"", "0", "00", "080", "65536", "99999", "100000", "+80", "-1", " 80", "80 ", "8o", "٨٠", "0x50", "1e2"} {
		if port, valid := ParsePort(text); valid {
			test.Errorf("ParsePort(%q) = %d, want it refused", text, port)
		}
	}
}

func TestSegmentHelpers(test *testing.T) {
	for segment, want := range map[string][]string{
		"plain": {"plain"}, "a/b": {"a", "b"}, `a\b`: {"a", "b"}, `/a//b\`: {"a", "b"}, "": {}, "/": {},
	} {
		if got := SplitSeparators(segment); !slices.Equal(got, want) {
			test.Errorf("SplitSeparators(%q) = %q, want %q", segment, got, want)
		}
	}
	for segment, want := range map[string]bool{
		".": true, "..": true, ".;x": true, "..;jsessionid=1": true, "...": false, ".a": false, "a..": false, "": false, ";..": false,
	} {
		if got := IsDotSegment(segment); got != want {
			test.Errorf("IsDotSegment(%q) = %v", segment, got)
		}
	}
	for text, want := range map[string]bool{"plain text": false, "tab\there": true, "line\nbreak": true, "nul\x00": true, "del\x7f": true, "ümlaut": false, "": false} {
		if got := HasControlCharacter(text); got != want {
			test.Errorf("HasControlCharacter(%q) = %v", text, got)
		}
	}
}

func FuzzRemoveQuery(fuzzTarget *testing.F) {
	for _, seed := range []string{"a=1;token=x&b=2", "token;a=1", "%74oken=x;;&", "a;token=1&=;"} {
		fuzzTarget.Add(seed)
	}
	isToken := func(key string) bool { return strings.EqualFold(key, "token") }
	fuzzTarget.Fuzz(func(test *testing.T, rawQuery string) {
		remaining := RemoveQuery(rawQuery, isToken)
		// Neither way of splitting finds the parameter afterwards.
		for key, part := range QueryParts(remaining) {
			if isToken(key) {
				test.Fatalf("%q left %q", rawQuery, remaining)
			}
			for inner := range strings.SplitSeq(part, ";") {
				if isToken(queryKey(inner)) {
					test.Fatalf("%q left %q", rawQuery, remaining)
				}
			}
		}
		if RemoveQuery(rawQuery, func(string) bool { return false }) != rawQuery {
			test.Fatalf("%q changed although nothing was removed", rawQuery)
		}
	})
}

func FuzzParse(fuzzTarget *testing.F) {
	for _, seed := range []string{
		"/https/example.com/443/a/b?x=1", "/https/[::1]/443/", "/wss/a.b/1/%2e", "/https/a/1/a%2Fb/",
	} {
		fuzzTarget.Add(seed)
	}
	fuzzTarget.Fuzz(func(test *testing.T, requestURI string) {
		parsed, parseError := Parse(requestURI)
		if parseError != nil {
			return
		}
		// Invariants of an accepted target.
		if parsed.Port < 1 || parsed.Port > 65535 || !strings.HasPrefix(parsed.RawPath, "/") {
			test.Fatalf("bad target %+v", parsed)
		}
		if strings.ContainsAny(parsed.Host, "@%/\\ ") {
			test.Fatalf("host %q", parsed.Host)
		}
		for _, segment := range parsed.Segments {
			isSeparator := func(character rune) bool { return character == '/' || character == '\\' }
			for _, piece := range strings.FieldsFunc(segment, isSeparator) {
				if withoutParameters, _, _ := strings.Cut(piece, ";"); withoutParameters == "." || withoutParameters == ".." {
					test.Fatalf("dot segment in %q", requestURI)
				}
			}
		}
		// Re-parsing the normalized form gives the same target.
		reparsed, reparseError := Parse(parsed.Base() + parsed.RawPath)
		if reparseError != nil || reparsed.Host != parsed.Host || reparsed.Path != parsed.Path {
			test.Fatalf("re-parse of %q: %+v, %v", requestURI, reparsed, reparseError)
		}
	})
}
