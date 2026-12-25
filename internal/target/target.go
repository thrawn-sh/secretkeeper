// SPDX-License-Identifier: AGPL-3.0-or-later

// Package target parses and normalizes the proxy URL scheme
//
//	/<scheme>/<host>/<port>/<path>?<query>
//
// Anything ambiguous is rejected rather than silently cleaned up.
package target

import (
	"iter"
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

func (targetError *Error) Error() string { return "bad target: " + targetError.Reason }

func fail(reason string) error { return &Error{Reason: reason} }

// Reasons for a rejected target.
const (
	ReasonForm         = "not_origin_form"
	ReasonScheme       = "bad_scheme"
	ReasonEncodedHost  = "encoded_host"
	ReasonUserinfo     = "userinfo"
	ReasonHost         = "bad_host"
	ReasonPort         = "bad_port"
	ReasonDotSegment   = "dot_segment"
	ReasonEmptySegment = "empty_segment"
	ReasonEscape       = "bad_escape"
	ReasonControl      = "control_char"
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
func (requestTarget Target) Secure() bool {
	return requestTarget.Scheme == "https" || requestTarget.Scheme == "wss"
}

// HTTPScheme maps ws/wss to the scheme used for the upstream request.
func (requestTarget Target) HTTPScheme() string {
	if requestTarget.Secure() {
		return "https"
	}
	return "http"
}

// Authority returns host:port for dialing.
func (requestTarget Target) Authority() string {
	return requestTarget.Host + ":" + strconv.Itoa(requestTarget.Port)
}

// HostHeader returns the Host header: the port only when not the default.
func (requestTarget Target) HostHeader() string {
	if (requestTarget.Secure() && requestTarget.Port == 443) || (!requestTarget.Secure() && requestTarget.Port == 80) {
		return requestTarget.Host
	}
	return requestTarget.Authority()
}

// Base returns the proxy-form prefix "/<scheme>/<host>/<port>".
func (requestTarget Target) Base() string {
	return Base(requestTarget.Scheme, requestTarget.Host, requestTarget.Port)
}

// Base returns the proxy-form prefix "/<scheme>/<host>/<port>".
func Base(scheme, host string, port int) string {
	return "/" + scheme + "/" + host + "/" + strconv.Itoa(port)
}

// Parse parses an origin-form request URI.
func Parse(requestURI string) (Target, error) {
	if !strings.HasPrefix(requestURI, "/") {
		return Target{}, fail(ReasonForm)
	}
	rawPathWithTarget, query, _ := strings.Cut(requestURI, "?")
	if HasControlCharacter(query) {
		return Target{}, fail(ReasonControl)
	}
	parts := strings.SplitN(rawPathWithTarget[1:], "/", 4)
	if len(parts) < 3 {
		return Target{}, fail(ReasonForm)
	}
	requestTarget := Target{RawQuery: query}

	switch parts[0] {
	case "https", "wss", "http", "ws":
		requestTarget.Scheme = parts[0]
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
	normalizedHost, normalizeError := hostmatch.Normalize(host)
	if normalizeError != nil {
		return Target{}, fail(ReasonHost)
	}
	requestTarget.Host = normalizedHost

	port, valid := ParsePort(parts[2])
	if !valid {
		return Target{}, fail(ReasonPort)
	}
	requestTarget.Port = port

	requestTarget.RawPath = "/"
	if len(parts) == 4 {
		requestTarget.RawPath = "/" + parts[3]
	}
	if decodeError := requestTarget.decodePath(); decodeError != nil {
		return Target{}, decodeError
	}
	// The path is forwarded as RawPath. Go drops RawPath and escapes Path
	// again when RawPath holds a byte that must be escaped ({, |, space,
	// non-ASCII, ...); an encoded slash would then reach the upstream as a
	// real one. Such paths are refused, so the checked path is the sent one.
	if (&url.URL{Path: requestTarget.Path, RawPath: requestTarget.RawPath}).EscapedPath() != requestTarget.RawPath {
		return Target{}, fail(ReasonEscape)
	}
	return requestTarget, nil
}

// ParsePort parses a port: 1-65535 in decimal, without sign or leading
// zeros. Every place that reads a port uses it, so a port has one spelling.
func ParsePort(text string) (int, bool) {
	if text == "" || len(text) > 5 || text[0] == '0' {
		return 0, false
	}
	for _, character := range text {
		if character < '0' || character > '9' {
			return 0, false
		}
	}
	port, conversionError := strconv.Atoi(text)
	if conversionError != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func (requestTarget *Target) decodePath() error {
	rawSegments := strings.Split(requestTarget.RawPath[1:], "/")
	segments := make([]string, len(rawSegments))
	for index, rawSegment := range rawSegments {
		if rawSegment == "" && index != len(rawSegments)-1 {
			return fail(ReasonEmptySegment)
		}
		segment, unescapeError := url.PathUnescape(rawSegment)
		if unescapeError != nil {
			return fail(ReasonEscape)
		}
		if HasControlCharacter(segment) || HasControlCharacter(rawSegment) {
			return fail(ReasonControl)
		}
		for _, piece := range SplitSeparators(segment) {
			if IsDotSegment(piece) {
				return fail(ReasonDotSegment)
			}
		}
		if IsDotSegment(segment) {
			return fail(ReasonDotSegment)
		}
		segments[index] = segment
	}
	if len(segments) == 1 && segments[0] == "" {
		segments = []string{""}
	}
	requestTarget.Segments = segments
	requestTarget.Path = "/" + strings.Join(segments, "/")
	return nil
}

// HasControlCharacter reports whether text contains an ASCII control
// character (below 0x20, or DEL).
func HasControlCharacter(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] < 0x20 || text[index] == 0x7f {
			return true
		}
	}
	return false
}

// SplitSeparators splits a decoded segment at the slashes and backslashes
// it contains: they were encoded in the request (%2F, %5C), and an upstream
// that decodes the path before routing sees several segments.
func SplitSeparators(segment string) []string {
	return strings.FieldsFunc(segment, func(character rune) bool { return character == '/' || character == '\\' })
}

// QueryParts returns the parts of a raw query (what stands between "&")
// in their order, each with its decoded key. A key that cannot be decoded
// stands as it is written.
func QueryParts(rawQuery string) iter.Seq2[string, string] {
	return func(yield func(key, part string) bool) {
		if rawQuery == "" {
			return
		}
		for part := range strings.SplitSeq(rawQuery, "&") {
			key, _, _ := strings.Cut(part, "=")
			if decodedKey, unescapeError := url.QueryUnescape(key); unescapeError == nil {
				key = decodedKey
			}
			if !yield(key, part) {
				return
			}
		}
	}
}

// QueryKeys returns the decoded, sorted, de-duplicated query keys.
func QueryKeys(rawQuery string) []string {
	seen := map[string]bool{}
	var keys []string
	for key, part := range QueryParts(rawQuery) {
		if part != "" && !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

// IsDotSegment reports "." and "..", also with path parameters: servers
// based on Tomcat remove ";…" from a segment before resolving dot
// segments, so "..;x" goes up a level there.
func IsDotSegment(segment string) bool {
	withoutParameters, _, _ := strings.Cut(segment, ";")
	return withoutParameters == "." || withoutParameters == ".."
}
