// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gitproto classifies git smart-HTTP requests and reads push commands.
package gitproto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

type Operation int

// None: not a git request.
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

func (operation Operation) IsPush() bool {
	return operation == InfoRefsReceive || operation == ReceivePack
}

// Classify returns the operation and the repository segments (the path before
// the git suffix, ".git" removed). Suffixes match case-insensitively, without
// trailing empty segments and with any method: no variant slips past git rules.
func Classify(method string, segments []string, rawQuery string) (Operation, []string) {
	// repo.git%2Finfo%2Frefs: upstreams that decode the path split there too.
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
		split = append(split, target.SplitSeparators(segment)...)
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

// Push is what a receive-pack body asks for before the pack data.
type Push struct {
	Updates []RefUpdate
	// git push -o; forges act on them (GitLab: merge requests, CI variables).
	Options []string
	// The bytes read; they go upstream before the rest of the body.
	Consumed []byte
}

// MaxCommands limits the bytes read for the commands and options of a push.
const MaxCommands = 1 << 20

var (
	ErrorMalformed   = errors.New("malformed pkt-line")
	ErrorTooLarge    = errors.New("push command list too large")
	ErrorUnsupported = errors.New("unsupported push (push certificate)")
)

// Announces that push options follow the commands.
const pushOptionsCapability = "push-options"

// ReadCommands reads the commands up to the first flush packet and, when
// announced, the push options up to the second. It refuses what git would read
// differently: git cuts every line at a NUL.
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
			// From a shallow clone; git reads no capabilities from these lines.
			if strings.Contains(text, "\x00") {
				return Push{}, fmt.Errorf("%w: NUL in shallow line", ErrorMalformed)
			}
			continue
		}
		if beforeFirstCommand {
			text, capabilities, _ = strings.Cut(text, "\x00")
			beforeFirstCommand = false
		} else if strings.Contains(text, "\x00") {
			// git cuts the line at a NUL and would use another ref name.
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
	// Broader than git's test: a false hit reads the next packets as options.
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
				// git cuts an option at a NUL, and its client sends no line breaks.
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

// ValidReference applies the rules of git check-ref-format.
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
