// SPDX-License-Identifier: AGPL-3.0-or-later

package gitproto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	seg := func(p string) []string { return strings.Split(strings.TrimPrefix(p, "/"), "/") }
	tests := []struct {
		method, path, query string
		op                  Operation
		repo                string
	}{
		{"GET", "/org/repo.git/info/refs", "service=git-upload-pack", InfoRefsUpload, "org/repo"},
		{"GET", "/org/repo/info/refs", "service=git-receive-pack", InfoRefsReceive, "org/repo"},
		{"POST", "/org/repo.git/git-upload-pack", "", UploadPack, "org/repo"},
		{"POST", "/org/repo.git/git-receive-pack", "", ReceivePack, "org/repo"},
		{"GET", "/org/proj/_git/repo/info/refs", "service=git-upload-pack", InfoRefsUpload, "org/proj/_git/repo"},
		{"GET", "/org/repo.git/info/refs", "", Dumb, "org/repo"},
		{"GET", "/org/repo.git/info/refs", "service=git-upload-pack&service=git-receive-pack", Dumb, "org/repo"},
		{"POST", "/org/repo.git/info/refs", "service=git-upload-pack", Dumb, "org/repo"},
		{"GET", "/org/repo.git/git-receive-pack", "", Dumb, "org/repo"},
		{"GET", "/api/v1/repos", "", None, ""},
		{"GET", "/info/refs", "service=git-upload-pack", None, ""},
	}
	for _, tt := range tests {
		op, repo := Classify(tt.method, seg(tt.path), tt.query)
		if op != tt.op || strings.Join(repo, "/") != tt.repo {
			t.Errorf("%s %s?%s = %v %q, want %v %q", tt.method, tt.path, tt.query, op, strings.Join(repo, "/"), tt.op, tt.repo)
		}
	}
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

const (
	zero = "0000000000000000000000000000000000000000"
	oidA = "1111111111111111111111111111111111111111"
	oidB = "2222222222222222222222222222222222222222"
)

func TestReadCommands(t *testing.T) {
	body := pkt(zero+" "+oidA+" refs/heads/agent/x\x00report-status side-band-64k\n") +
		pkt(oidA+" "+zero+" refs/heads/agent/old\n") +
		"0000" + "PACK...binary..."
	updates, consumed, err := ReadCommands(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	want := []RefUpdate{
		{OldObjectID: zero, NewObjectID: oidA, Ref: "refs/heads/agent/x"},
		{OldObjectID: oidA, NewObjectID: zero, Ref: "refs/heads/agent/old"},
	}
	if !reflect.DeepEqual(updates, want) {
		t.Fatalf("got %+v", updates)
	}
	if !updates[1].Delete() || updates[0].Delete() {
		t.Fatal("Delete wrong")
	}
	if !strings.HasSuffix(string(consumed), "0000") || !strings.HasPrefix(body, string(consumed)) {
		t.Fatalf("consumed = %q", consumed)
	}

	// consumed + rest must give back the original body
	r := strings.NewReader(body)
	_, consumed, err = ReadCommands(r)
	if err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	if got := string(consumed) + string(rest); got != body {
		t.Fatalf("body not preserved:\n%q\n%q", got, body)
	}
}

func TestReadCommandsErrors(t *testing.T) {
	tests := []struct {
		body string
		err  error
	}{
		{"", ErrorMalformed},
		{"zzzz", ErrorMalformed},
		{"0003", ErrorMalformed},
		{pkt("garbage\n") + "0000", ErrorMalformed},
		{pkt(zero + " " + oidB + "\n"), ErrorMalformed},
		{pkt("push-cert\x00caps\n") + "0000", ErrorUnsupported},
		{pkt(zero+" "+oidA+" refs/heads/x\n") + strings.Repeat(pkt(strings.Repeat("s", 60000)), 20), ErrorMalformed},
	}
	for i, tt := range tests {
		if _, _, err := ReadCommands(strings.NewReader(tt.body)); !errors.Is(err, tt.err) {
			t.Errorf("%d: err = %v, want %v", i, err, tt.err)
		}
	}
	big := bytes.Repeat([]byte(pkt("shallow "+oidA+"\n")), MaxCommands/50)
	if _, _, err := ReadCommands(bytes.NewReader(big)); !errors.Is(err, ErrorTooLarge) && !errors.Is(err, ErrorMalformed) {
		t.Errorf("big: %v", err)
	}
}
