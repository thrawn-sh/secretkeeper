// SPDX-License-Identifier: AGPL-3.0-or-later

// Package target parses and normalizes the proxy URL scheme
//
//	/<scheme>/<host>/<port>/<path>?<query>
//
// Anything ambiguous is rejected rather than silently cleaned up.
package target

import (
	"net/url"
	"slices"
	"strconv"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
)

// Error is a rejected target. Reason is a stable code for the log.
type Error struct {
	Reason string
}

func (e *Error) Error() string { return "bad target: " + e.Reason }

func fail(reason string) error { return &Error{Reason: reason} }

// Reasons for a rejected target.
const (
	ReasonForm        = "not_origin_form"
	ReasonScheme      = "bad_scheme"
	ReasonEncodedHost = "encoded_host"
	ReasonUserinfo    = "userinfo"
	ReasonHost        = "bad_host"
	ReasonPort        = "bad_port"
	ReasonDotSegment  = "dot_segment"
	ReasonEmptySeg    = "empty_segment"
	ReasonEscape      = "bad_escape"
	ReasonControl     = "control_char"
)

// Target is a parsed, normalized request target.
type Target struct {
	Scheme   string   // https, wss, http or ws
	Host     string   // normalized (hostmatch.Normalize)
	Port     int      // 1-65535
	RawPath  string   // escaped path as received, starts with "/"
	Path     string   // decoded path
	Segments []string // decoded segments; a trailing "/" gives a final ""
	RawQuery string   // forwarded unchanged
}

// Secure reports whether the scheme uses TLS.
func (t Target) Secure() bool { return t.Scheme == "https" || t.Scheme == "wss" }

// HTTPScheme maps ws/wss to the scheme used for the upstream request.
func (t Target) HTTPScheme() string {
	if t.Secure() {
		return "https"
	}
	return "http"
}

// Authority returns host:port for dialing.
func (t Target) Authority() string { return t.Host + ":" + strconv.Itoa(t.Port) }

// HostHeader returns the Host header: the port only when not the default.
func (t Target) HostHeader() string {
	if (t.Secure() && t.Port == 443) || (!t.Secure() && t.Port == 80) {
		return t.Host
	}
	return t.Authority()
}

// Base returns the proxy-form prefix "/<scheme>/<host>/<port>".
func (t Target) Base() string { return Base(t.Scheme, t.Host, t.Port) }

// Base returns the proxy-form prefix "/<scheme>/<host>/<port>".
func Base(scheme, host string, port int) string {
	return "/" + scheme + "/" + host + "/" + strconv.Itoa(port)
}

// Parse parses an origin-form request URI.
func Parse(requestURI string) (Target, error) {
	if !strings.HasPrefix(requestURI, "/") {
		return Target{}, fail(ReasonForm)
	}
	raw, query, _ := strings.Cut(requestURI, "?")
	if hasControl(query) {
		return Target{}, fail(ReasonControl)
	}
	parts := strings.SplitN(raw[1:], "/", 4)
	if len(parts) < 3 {
		return Target{}, fail(ReasonForm)
	}
	t := Target{RawQuery: query}

	switch parts[0] {
	case "https", "wss", "http", "ws":
		t.Scheme = parts[0]
	default:
		return Target{}, fail(ReasonScheme)
	}

	host := parts[1]
	switch {
	case strings.Contains(host, "%"):
		return Target{}, fail(ReasonEncodedHost)
	case strings.Contains(host, "@"):
		return Target{}, fail(ReasonUserinfo)
	case strings.Contains(host, ":") && !strings.HasPrefix(host, "["):
		return Target{}, fail(ReasonHost)
	}
	h, err := hostmatch.Normalize(host)
	if err != nil {
		return Target{}, fail(ReasonHost)
	}
	t.Host = h

	port, ok := parsePort(parts[2])
	if !ok {
		return Target{}, fail(ReasonPort)
	}
	t.Port = port

	t.RawPath = "/"
	if len(parts) == 4 {
		t.RawPath = "/" + parts[3]
	}
	if err := t.decodePath(); err != nil {
		return Target{}, err
	}
	return t, nil
}

// parsePort accepts 1-65535 without sign or leading zeros.
func parsePort(s string) (int, bool) {
	if s == "" || len(s) > 5 || s[0] == '0' {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func (t *Target) decodePath() error {
	rawSegs := strings.Split(t.RawPath[1:], "/")
	segs := make([]string, len(rawSegs))
	for i, rs := range rawSegs {
		if rs == "" && i != len(rawSegs)-1 {
			return fail(ReasonEmptySeg)
		}
		s, err := url.PathUnescape(rs)
		if err != nil {
			return fail(ReasonEscape)
		}
		if hasControl(s) || hasControl(rs) {
			return fail(ReasonControl)
		}
		for _, piece := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
			if piece == "." || piece == ".." {
				return fail(ReasonDotSegment)
			}
		}
		if s == "." || s == ".." {
			return fail(ReasonDotSegment)
		}
		segs[i] = s
	}
	if len(segs) == 1 && segs[0] == "" {
		segs = []string{""}
	}
	t.Segments = segs
	t.Path = "/" + strings.Join(segs, "/")
	return nil
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// QueryKeys returns the decoded, sorted, de-duplicated query keys.
func QueryKeys(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, kv := range strings.Split(rawQuery, "&") {
		if kv == "" {
			continue
		}
		k, _, _ := strings.Cut(kv, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}
