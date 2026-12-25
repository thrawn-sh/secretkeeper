// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gitproto recognizes git smart-HTTP requests and reads the ref
// updates at the start of a receive-pack (push) request.
package gitproto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

// Operation is a git smart-HTTP operation.
type Operation int

// Operations. None means the request is not a git request.
const (
	None Operation = iota
	InfoRefsUpload
	UploadPack
	InfoRefsReceive
	ReceivePack
	Dumb // info/refs without a service: the dumb protocol, never allowed
)

func (operation Operation) String() string {
	return [...]string{"none", "info-refs-upload", "upload-pack", "info-refs-receive", "receive-pack", "dumb"}[operation]
}

// IsFetch reports whether the operation reads (clone, fetch, pull).
func (operation Operation) IsFetch() bool {
	return operation == InfoRefsUpload || operation == UploadPack
}

// IsPush reports whether the operation writes.
func (operation Operation) IsPush() bool {
	return operation == InfoRefsReceive || operation == ReceivePack
}

// Classify recognizes a git request from its method, decoded path segments
// and raw query. It returns the operation and the repository segments
// (the path before the git suffix, with a ".git" suffix removed).
//
// Any request that looks like git, including with an unexpected method,
// is classified, so that only git rules can allow it.
//
// Servers differ in how they route paths: some drop a trailing slash, some
// ignore case. The suffixes are therefore matched without trailing empty
// segments and case-insensitively, so such a variant is still recognized
// as git and cannot slip past the git rules.
func Classify(method string, segments []string, rawQuery string) (Operation, []string) {
	// An encoded slash or backslash inside a segment (repo.git%2Finfo%2Frefs)
	// is a separator for upstreams that decode the path: split there too.
	segments = splitEncodedSeparators(segments)
	for len(segments) > 0 && segments[len(segments)-1] == "" {
		segments = segments[:len(segments)-1]
	}
	count := len(segments)
	lastSegment := func(offset int) string { return strings.ToLower(segments[count-offset]) }
	if count >= 2 && lastSegment(2) == "info" && lastSegment(1) == "refs" {
		repository := trimRepository(segments[:count-2])
		query, parseError := url.ParseQuery(rawQuery)
		if parseError != nil {
			return Dumb, repository
		}
		switch {
		case method != "GET" && method != "HEAD":
			return Dumb, repository
		case len(query["service"]) != 1:
			return Dumb, repository
		case query.Get("service") == "git-upload-pack":
			return InfoRefsUpload, repository
		case query.Get("service") == "git-receive-pack":
			return InfoRefsReceive, repository
		default:
			return Dumb, repository
		}
	}
	if count >= 1 {
		switch lastSegment(1) {
		case "git-upload-pack":
			if method != "POST" {
				return Dumb, trimRepository(segments[:count-1])
			}
			return UploadPack, trimRepository(segments[:count-1])
		case "git-receive-pack":
			if method != "POST" {
				return Dumb, trimRepository(segments[:count-1])
			}
			return ReceivePack, trimRepository(segments[:count-1])
		}
	}
	return None, nil
}

func splitEncodedSeparators(segments []string) []string {
	var split []string
	for _, segment := range segments {
		split = append(split, strings.FieldsFunc(segment, func(character rune) bool { return character == '/' || character == '\\' })...)
		if segment == "" {
			split = append(split, "")
		}
	}
	return split
}

func trimRepository(segments []string) []string {
	trimmed := append([]string(nil), segments...)
	if len(trimmed) > 0 {
		trimmed[len(trimmed)-1] = strings.TrimSuffix(trimmed[len(trimmed)-1], ".git")
	}
	return trimmed
}

// RefUpdate is one command of a push.
type RefUpdate struct {
	OldObjectID, NewObjectID, Reference string
}

// Delete reports whether the update deletes the ref.
func (update RefUpdate) Delete() bool { return strings.Trim(update.NewObjectID, "0") == "" }

// MaxCommands limits the bytes read for the command list of a push.
const MaxCommands = 1 << 20

// Errors of ReadCommands.
var (
	ErrorMalformed   = errors.New("malformed pkt-line")
	ErrorTooLarge    = errors.New("push command list too large")
	ErrorUnsupported = errors.New("unsupported push (push certificate)")
)

// ReadCommands reads the ref update commands at the start of a
// receive-pack request body up to the first flush packet. It returns the
// updates and the bytes it consumed, which must be sent on before the rest
// of the body.
func ReadCommands(body io.Reader) ([]RefUpdate, []byte, error) {
	var consumed bytes.Buffer
	// No buffering: every byte read is in consumed, nothing is read ahead.
	reader := io.TeeReader(io.LimitReader(body, MaxCommands+1), &consumed)
	var updates []RefUpdate
	first := true
	for {
		var lengthHeader [4]byte
		if _, readError := io.ReadFull(reader, lengthHeader[:]); readError != nil {
			return nil, nil, ErrorMalformed
		}
		length, parseError := strconv.ParseUint(string(lengthHeader[:]), 16, 16)
		if parseError != nil {
			return nil, nil, ErrorMalformed
		}
		if length == 0 { // flush
			break
		}
		if length < 4 {
			return nil, nil, ErrorMalformed
		}
		line := make([]byte, length-4)
		if _, readError := io.ReadFull(reader, line); readError != nil {
			if consumed.Len() > MaxCommands {
				return nil, nil, ErrorTooLarge
			}
			return nil, nil, ErrorMalformed
		}
		if consumed.Len() > MaxCommands {
			return nil, nil, ErrorTooLarge
		}
		text := strings.TrimSuffix(string(line), "\n")
		if first {
			text, _, _ = strings.Cut(text, "\x00") // capabilities
			first = false
		} else if strings.Contains(text, "\x00") {
			// git cuts every line at a NUL; the ref name it uses would
			// differ from the one checked here.
			return nil, nil, fmt.Errorf("%w: NUL in command", ErrorMalformed)
		}
		if strings.HasPrefix(text, "push-cert") {
			return nil, nil, ErrorUnsupported
		}
		if strings.HasPrefix(text, "shallow ") {
			continue
		}
		update, commandError := parseCommand(text)
		if commandError != nil {
			return nil, nil, commandError
		}
		updates = append(updates, update)
	}
	return updates, consumed.Bytes(), nil
}

func parseCommand(text string) (RefUpdate, error) {
	fields := strings.Split(text, " ")
	if len(fields) != 3 || !isObjectID(fields[0]) || !isObjectID(fields[1]) || len(fields[0]) != len(fields[1]) || !strings.HasPrefix(fields[2], "refs/") {
		return RefUpdate{}, fmt.Errorf("%w: bad command", ErrorMalformed)
	}
	if !ValidReference(fields[2]) {
		return RefUpdate{}, fmt.Errorf("%w: invalid ref name", ErrorMalformed)
	}
	return RefUpdate{OldObjectID: fields[0], NewObjectID: fields[1], Reference: fields[2]}, nil
}

func isObjectID(text string) bool {
	if len(text) != 40 && len(text) != 64 {
		return false
	}
	for index := 0; index < len(text); index++ {
		character := text[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

// ValidReference applies the rules of git check-ref-format: no control
// characters, space, ~ ^ : ? * [ or backslash, no "..", "@{" or "//", no
// component starting with "." or ending with ".lock", not ending with "/"
// or ".".
func ValidReference(reference string) bool {
	if reference == "" || reference == "@" || strings.HasSuffix(reference, "/") || strings.HasSuffix(reference, ".") ||
		strings.Contains(reference, "..") || strings.Contains(reference, "@{") || strings.Contains(reference, "//") {
		return false
	}
	for index := 0; index < len(reference); index++ {
		character := reference[index]
		if character < 0x20 || character == 0x7f || strings.IndexByte(" ~^:?*[\\", character) >= 0 {
			return false
		}
	}
	for _, component := range strings.Split(reference, "/") {
		if strings.HasPrefix(component, ".") || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return true
}
