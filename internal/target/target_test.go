// SPDX-License-Identifier: AGPL-3.0-or-later

package target

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParseOK(t *testing.T) {
	tests := []struct {
		uri  string
		want Target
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
	for _, tt := range tests {
		got, err := Parse(tt.uri)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.uri, err)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Parse(%q) =\n %+v\nwant\n %+v", tt.uri, got, tt.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct{ uri, reason string }{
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
		{"/https/example.com/443/a//b", ReasonEmptySeg},
		{"/https/example.com/443//", ReasonEmptySeg},
		{"/https/example.com/443/a%zz", ReasonEscape},
		{"/https/example.com/443/a%00b", ReasonControl},
		{"/https/example.com/443/a%0d%0ab", ReasonControl},
	}
	for _, tt := range tests {
		_, err := Parse(tt.uri)
		var e *Error
		if !errors.As(err, &e) || e.Reason != tt.reason {
			t.Errorf("Parse(%q) err = %v, want %s", tt.uri, err, tt.reason)
		}
	}
}

func TestQueryKeys(t *testing.T) {
	got := QueryKeys("b=1&a=2&b=3&c%20d=4&&e")
	want := []string{"a", "b", "c d", "e"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"/https/example.com/443/a/b?x=1", "/https/[::1]/443/", "/wss/a.b/1/%2e", "/https/a/1/a%2Fb/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		tg, err := Parse(uri)
		if err != nil {
			return
		}
		// Invariants of an accepted target.
		if tg.Port < 1 || tg.Port > 65535 || !strings.HasPrefix(tg.RawPath, "/") {
			t.Fatalf("bad target %+v", tg)
		}
		if strings.ContainsAny(tg.Host, "@%/\\ ") {
			t.Fatalf("host %q", tg.Host)
		}
		for _, s := range tg.Segments {
			for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
				if p == "." || p == ".." {
					t.Fatalf("dot segment in %q", uri)
				}
			}
		}
		// Re-parsing the normalized form gives the same target.
		again, err := Parse(tg.Base() + tg.RawPath)
		if err != nil || again.Host != tg.Host || again.Path != tg.Path {
			t.Fatalf("re-parse of %q: %+v, %v", uri, again, err)
		}
	})
}
