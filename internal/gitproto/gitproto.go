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

func (o Operation) String() string {
	return [...]string{"none", "info-refs-upload", "upload-pack", "info-refs-receive", "receive-pack", "dumb"}[o]
}

// IsFetch reports whether the operation reads (clone, fetch, pull).
func (o Operation) IsFetch() bool { return o == InfoRefsUpload || o == UploadPack }

// IsPush reports whether the operation writes.
func (o Operation) IsPush() bool { return o == InfoRefsReceive || o == ReceivePack }

// Classify recognizes a git request from its method, decoded path segments
// and raw query. It returns the operation and the repository segments
// (the path before the git suffix, with a ".git" suffix removed).
//
// Any request that looks like git, including with an unexpected method,
// is classified, so that only git rules can allow it.
func Classify(method string, segments []string, rawQuery string) (Operation, []string) {
	n := len(segments)
	if n >= 3 && segments[n-2] == "info" && segments[n-1] == "refs" {
		repo := trimRepo(segments[:n-2])
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return Dumb, repo
		}
		switch {
		case method != "GET" && method != "HEAD":
			return Dumb, repo
		case len(q["service"]) != 1:
			return Dumb, repo
		case q.Get("service") == "git-upload-pack":
			return InfoRefsUpload, repo
		case q.Get("service") == "git-receive-pack":
			return InfoRefsReceive, repo
		default:
			return Dumb, repo
		}
	}
	if n >= 2 {
		switch segments[n-1] {
		case "git-upload-pack":
			if method != "POST" {
				return Dumb, trimRepo(segments[:n-1])
			}
			return UploadPack, trimRepo(segments[:n-1])
		case "git-receive-pack":
			if method != "POST" {
				return Dumb, trimRepo(segments[:n-1])
			}
			return ReceivePack, trimRepo(segments[:n-1])
		}
	}
	return None, nil
}

func trimRepo(segs []string) []string {
	out := append([]string(nil), segs...)
	if len(out) > 0 {
		out[len(out)-1] = strings.TrimSuffix(out[len(out)-1], ".git")
	}
	return out
}

// RefUpdate is one command of a push.
type RefUpdate struct {
	OldObjectID, NewObjectID, Ref string
}

// Delete reports whether the update deletes the ref.
func (u RefUpdate) Delete() bool { return strings.Trim(u.NewObjectID, "0") == "" }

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
	r := io.TeeReader(io.LimitReader(body, MaxCommands+1), &consumed)
	var updates []RefUpdate
	first := true
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, nil, ErrorMalformed
		}
		n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
		if err != nil {
			return nil, nil, ErrorMalformed
		}
		if n == 0 { // flush
			break
		}
		if n < 4 {
			return nil, nil, ErrorMalformed
		}
		line := make([]byte, n-4)
		if _, err := io.ReadFull(r, line); err != nil {
			if consumed.Len() > MaxCommands {
				return nil, nil, ErrorTooLarge
			}
			return nil, nil, ErrorMalformed
		}
		if consumed.Len() > MaxCommands {
			return nil, nil, ErrorTooLarge
		}
		s := strings.TrimSuffix(string(line), "\n")
		if first {
			s, _, _ = strings.Cut(s, "\x00") // capabilities
			first = false
		}
		if strings.HasPrefix(s, "push-cert") {
			return nil, nil, ErrorUnsupported
		}
		if strings.HasPrefix(s, "shallow ") {
			continue
		}
		u, err := parseCommand(s)
		if err != nil {
			return nil, nil, err
		}
		updates = append(updates, u)
	}
	return updates, consumed.Bytes(), nil
}

func parseCommand(s string) (RefUpdate, error) {
	f := strings.Split(s, " ")
	if len(f) != 3 || !isOID(f[0]) || !isOID(f[1]) || len(f[0]) != len(f[1]) || !strings.HasPrefix(f[2], "refs/") {
		return RefUpdate{}, fmt.Errorf("%w: bad command", ErrorMalformed)
	}
	return RefUpdate{OldObjectID: f[0], NewObjectID: f[1], Ref: f[2]}, nil
}

func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
