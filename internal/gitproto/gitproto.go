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

// Push is the start of a receive-pack request body: everything a push asks
// for before the pack data.
type Push struct {
	// Updates are the ref update commands.
	Updates []RefUpdate
	// Options are the push options (git push -o). They follow the commands
	// when the client announces the push-options capability, and forges act
	// on them: GitLab creates and merges merge requests and sets CI
	// variables from push options.
	Options []string
	// Consumed holds the bytes read; they must be sent on before the rest
	// of the body.
	Consumed []byte
}

// MaxCommands limits the bytes read for the commands and options of a push.
const MaxCommands = 1 << 20

// Errors of ReadCommands.
var (
	ErrorMalformed   = errors.New("malformed pkt-line")
	ErrorTooLarge    = errors.New("push command list too large")
	ErrorUnsupported = errors.New("unsupported push (push certificate)")
)

// pushOptionsCapability is the capability a client sends when a list of
// push options follows the commands.
const pushOptionsCapability = "push-options"

// ReadCommands reads the start of a receive-pack request body: the ref
// update commands up to the first flush packet and, when the client
// announces push options, the options up to the second.
//
// It reads what git's receive-pack reads, and refuses what git would read
// differently from the text checked here: git takes capabilities from any
// line with a NUL and cuts every line there.
func ReadCommands(body io.Reader) (Push, error) {
	var consumed bytes.Buffer
	// No buffering: every byte read is in consumed, nothing is read ahead.
	reader := io.TeeReader(io.LimitReader(body, MaxCommands+1), &consumed)
	var push Push
	capabilities, beforeFirstCommand := "", true
	for {
		line, flush, readError := readPacket(reader, &consumed)
		if readError != nil {
			return Push{}, readError
		}
		if flush {
			break
		}
		text := strings.TrimSuffix(string(line), "\n")
		if strings.HasPrefix(text, "shallow ") {
			// Sent before the commands by a shallow clone; git reads no
			// capabilities from these lines.
			if strings.Contains(text, "\x00") {
				return Push{}, fmt.Errorf("%w: NUL in shallow line", ErrorMalformed)
			}
			continue
		}
		if beforeFirstCommand {
			text, capabilities, _ = strings.Cut(text, "\x00")
			beforeFirstCommand = false
		} else if strings.Contains(text, "\x00") {
			// git cuts every line at a NUL; the ref name it uses would
			// differ from the one checked here.
			return Push{}, fmt.Errorf("%w: NUL in command", ErrorMalformed)
		}
		if strings.HasPrefix(text, "push-cert") {
			return Push{}, ErrorUnsupported
		}
		update, commandError := parseCommand(text)
		if commandError != nil {
			return Push{}, commandError
		}
		push.Updates = append(push.Updates, update)
	}
	// A superset of how git finds the capability: a client that only looks
	// like it announces options gets its next packets read as options, and
	// refused if they are not.
	if strings.Contains(capabilities, pushOptionsCapability) {
		for {
			line, flush, readError := readPacket(reader, &consumed)
			if readError != nil {
				return Push{}, readError
			}
			if flush {
				break
			}
			option := strings.TrimSuffix(string(line), "\n")
			if strings.ContainsFunc(option, func(character rune) bool { return character < 0x20 || character == 0x7f }) {
				// git cuts an option at a NUL, and its client sends no
				// line breaks.
				return Push{}, fmt.Errorf("%w: control character in push option", ErrorMalformed)
			}
			push.Options = append(push.Options, option)
		}
	}
	push.Consumed = consumed.Bytes()
	return push, nil
}

// readPacket reads one pkt-line; flush is set for the flush packet "0000".
func readPacket(reader io.Reader, consumed *bytes.Buffer) (line []byte, flush bool, failure error) {
	var lengthHeader [4]byte
	if _, readError := io.ReadFull(reader, lengthHeader[:]); readError != nil {
		return nil, false, tooLargeOr(consumed, ErrorMalformed)
	}
	length, parseError := strconv.ParseUint(string(lengthHeader[:]), 16, 16)
	if parseError != nil {
		return nil, false, ErrorMalformed
	}
	if length == 0 {
		return nil, true, nil
	}
	if length < 4 {
		return nil, false, ErrorMalformed
	}
	line = make([]byte, length-4)
	if _, readError := io.ReadFull(reader, line); readError != nil {
		return nil, false, tooLargeOr(consumed, ErrorMalformed)
	}
	if consumed.Len() > MaxCommands {
		return nil, false, ErrorTooLarge
	}
	return line, false, nil
}

func tooLargeOr(consumed *bytes.Buffer, otherwise error) error {
	if consumed.Len() > MaxCommands {
		return ErrorTooLarge
	}
	return otherwise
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
