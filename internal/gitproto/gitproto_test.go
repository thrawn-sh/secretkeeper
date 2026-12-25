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

func TestClassify(test *testing.T) {
	splitPath := func(path string) []string { return strings.Split(strings.TrimPrefix(path, "/"), "/") }
	testCases := []struct {
		method, path, query string
		operation           Operation
		repository          string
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
		// smart HTTP at the host root: still git, matches no repository
		{"GET", "/info/refs", "service=git-upload-pack", InfoRefsUpload, ""},
		{"POST", "/git-receive-pack", "", ReceivePack, ""},
		// variants a server may route the same way
		{"POST", "/org/repo.git/git-receive-pack/", "", ReceivePack, "org/repo"},
		{"POST", "/org/repo.git/Git-Receive-Pack", "", ReceivePack, "org/repo"},
		{"GET", "/org/repo.git/info/refs/", "service=git-receive-pack", InfoRefsReceive, "org/repo"},
		{"GET", "/org/repo.git/INFO/Refs", "service=git-receive-pack", InfoRefsReceive, "org/repo"},
	}
	// Decoded segments with an encoded slash or backslash (%2F, %5C).
	for _, segments := range [][]string{
		{"org", "repo.git/git-receive-pack"},
		{"org", "repo.git\\git-receive-pack"},
		{"org/repo.git", "git-receive-pack"},
	} {
		if operation, repository := Classify("POST", segments, ""); operation != ReceivePack || strings.Join(repository, "/") != "org/repo" {
			test.Errorf("%q = %v %q", segments, operation, repository)
		}
	}
	if operation, _ := Classify("GET", []string{"org", "repo.git/info/refs"}, "service=git-receive-pack"); operation != InfoRefsReceive {
		test.Errorf("encoded info/refs = %v", operation)
	}
	for _, testCase := range testCases {
		operation, repository := Classify(testCase.method, splitPath(testCase.path), testCase.query)
		if operation != testCase.operation || strings.Join(repository, "/") != testCase.repository {
			test.Errorf("%s %s?%s = %v %q, want %v %q", testCase.method, testCase.path, testCase.query,
				operation, strings.Join(repository, "/"), testCase.operation, testCase.repository)
		}
	}
}

func packetLine(text string) string { return fmt.Sprintf("%04x%s", len(text)+4, text) }

const (
	zeroObjectID = "0000000000000000000000000000000000000000"
	objectIDA    = "1111111111111111111111111111111111111111"
	objectIDB    = "2222222222222222222222222222222222222222"
)

func TestReadCommands(test *testing.T) {
	body := packetLine(zeroObjectID+" "+objectIDA+" refs/heads/agent/x\x00report-status side-band-64k\n") +
		packetLine(objectIDA+" "+zeroObjectID+" refs/heads/agent/old\n") +
		"0000" + "PACK...binary..."
	updates, consumed, readError := ReadCommands(strings.NewReader(body))
	if readError != nil {
		test.Fatal(readError)
	}
	want := []RefUpdate{
		{OldObjectID: zeroObjectID, NewObjectID: objectIDA, Reference: "refs/heads/agent/x"},
		{OldObjectID: objectIDA, NewObjectID: zeroObjectID, Reference: "refs/heads/agent/old"},
	}
	if !reflect.DeepEqual(updates, want) {
		test.Fatalf("got %+v", updates)
	}
	if !updates[1].Delete() || updates[0].Delete() {
		test.Fatal("Delete wrong")
	}
	if !strings.HasSuffix(string(consumed), "0000") || !strings.HasPrefix(body, string(consumed)) {
		test.Fatalf("consumed = %q", consumed)
	}

	// consumed + rest must give back the original body
	reader := strings.NewReader(body)
	_, consumed, readError = ReadCommands(reader)
	if readError != nil {
		test.Fatal(readError)
	}
	rest, _ := io.ReadAll(reader)
	if got := string(consumed) + string(rest); got != body {
		test.Fatalf("body not preserved:\n%q\n%q", got, body)
	}
}

func TestReadCommandsErrors(test *testing.T) {
	testCases := []struct {
		body      string
		wantError error
	}{
		{"", ErrorMalformed},
		{"zzzz", ErrorMalformed},
		{"0003", ErrorMalformed},
		{packetLine("garbage\n") + "0000", ErrorMalformed},
		{packetLine(zeroObjectID + " " + objectIDB + "\n"), ErrorMalformed},
		{packetLine("push-cert\x00caps\n") + "0000", ErrorUnsupported},
		// git cuts the second line at the NUL and would update refs/heads/main
		{packetLine(zeroObjectID+" "+objectIDA+" refs/heads/agent/x\x00caps\n") + packetLine(objectIDA+" "+objectIDB+" refs/heads/main\x00-agent\n") + "0000", ErrorMalformed},
		{packetLine(zeroObjectID+" "+objectIDA+" refs/heads/a..b\n") + "0000", ErrorMalformed},
		{packetLine(zeroObjectID+" "+objectIDA+" refs/heads/x\n") + strings.Repeat(packetLine(strings.Repeat("s", 60000)), 20), ErrorMalformed},
	}
	for index, testCase := range testCases {
		if _, _, readError := ReadCommands(strings.NewReader(testCase.body)); !errors.Is(readError, testCase.wantError) {
			test.Errorf("%d: error = %v, want %v", index, readError, testCase.wantError)
		}
	}
	large := bytes.Repeat([]byte(packetLine("shallow "+objectIDA+"\n")), MaxCommands/50)
	if _, _, readError := ReadCommands(bytes.NewReader(large)); !errors.Is(readError, ErrorTooLarge) && !errors.Is(readError, ErrorMalformed) {
		test.Errorf("large: %v", readError)
	}
}

func TestValidReference(test *testing.T) {
	for reference, want := range map[string]bool{
		"refs/heads/agent/x": true, "refs/heads/feature-1.2": true,
		"refs/heads/a..b": false, "refs/heads/x.lock": false, "refs/heads/.hidden": false, "refs/heads/x/": false,
		"refs/heads/x.": false, "refs/heads/a b": false, "refs/heads/a~1": false, "refs/heads/a^": false,
		"refs/heads/a:b": false, "refs/heads/a?": false, "refs/heads/a*": false, "refs/heads/a[": false,
		"refs/heads/a\\b": false, "refs/heads/a@{1}": false, "refs//heads": false, "refs/heads/a\x00b": false,
		"refs/heads/a\tb": false,
	} {
		if got := ValidReference(reference); got != want {
			test.Errorf("ValidReference(%q) = %v", reference, got)
		}
	}
}
