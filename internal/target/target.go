// SPDX-License-Identifier: AGPL-3.0-or-later

// Package target parses /<scheme>/<host>/<port>/<path>?<query> and rejects
// anything ambiguous.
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

type Target struct {
	Scheme   string   // https, wss, http or ws
	Host     string   // normalized (hostmatch.Normalize)
	Port     int      // 1-65535
	RawPath  string   // escaped path as received, starts with "/"
	Path     string   // decoded path
	Segments []string // decoded segments; a trailing "/" gives a final ""
	RawQuery string   // forwarded unchanged
}

func (requestTarget Target) Secure() bool {
	return requestTarget.Scheme == "https" || requestTarget.Scheme == "wss"
}

// HTTPScheme maps ws and wss to http and https.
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
	// Go re-escapes Path when RawPath holds a byte that must be escaped; %2F would
	// go out as "/". Refused, so the checked path is the sent one.
	if (&url.URL{Path: requestTarget.Path, RawPath: requestTarget.RawPath}).EscapedPath() != requestTarget.RawPath {
		return Target{}, fail(ReasonEscape)
	}
	return requestTarget, nil
}

// ParsePort accepts 1-65535 in decimal, without sign or leading zeros.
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

// HasControlCharacter reports bytes below 0x20 and DEL.
func HasControlCharacter(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] < 0x20 || text[index] == 0x7f {
			return true
		}
	}
	return false
}

// SplitSeparators splits a decoded segment at "/" and "\" (sent as %2F, %5C).
func SplitSeparators(segment string) []string {
	return strings.FieldsFunc(segment, func(character rune) bool { return character == '/' || character == '\\' })
}

// QueryParts yields each "&" part with its decoded key, raw if undecodable.
func QueryParts(rawQuery string) iter.Seq2[string, string] {
	return func(yield func(key, part string) bool) {
		if rawQuery == "" {
			return
		}
		for part := range strings.SplitSeq(rawQuery, "&") {
			if !yield(queryKey(part), part) {
				return
			}
		}
	}
}

func queryKey(part string) string {
	key, _, _ := strings.Cut(part, "=")
	if decodedKey, unescapeError := url.QueryUnescape(key); unescapeError == nil {
		return decodedKey
	}
	return key
}

// RemoveQuery drops the parameters whose decoded key remove reports, also
// behind ";": some upstreams split a query there too.
func RemoveQuery(rawQuery string, remove func(key string) bool) string {
	var keep []string
	for key, part := range QueryParts(rawQuery) {
		if remove(key) {
			continue
		}
		if strings.Contains(part, ";") {
			var keepInPart []string
			for inner := range strings.SplitSeq(part, ";") {
				if !remove(queryKey(inner)) {
					keepInPart = append(keepInPart, inner)
				}
			}
			if len(keepInPart) == 0 {
				continue
			}
			part = strings.Join(keepInPart, ";")
		}
		keep = append(keep, part)
	}
	return strings.Join(keep, "&")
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

// IsDotSegment reports "." and "..", also as "..;x": Tomcat drops ";x" first.
func IsDotSegment(segment string) bool {
	withoutParameters, _, _ := strings.Cut(segment, ";")
	return withoutParameters == "." || withoutParameters == ".."
}
