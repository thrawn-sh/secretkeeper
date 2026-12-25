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
	push, readError := ReadCommands(strings.NewReader(body))
	if readError != nil {
		test.Fatal(readError)
	}
	want := []RefUpdate{
		{OldObjectID: zeroObjectID, NewObjectID: objectIDA, Reference: "refs/heads/agent/x"},
		{OldObjectID: objectIDA, NewObjectID: zeroObjectID, Reference: "refs/heads/agent/old"},
	}
	if !reflect.DeepEqual(push.Updates, want) || len(push.Options) != 0 {
		test.Fatalf("got %+v", push)
	}
	if !strings.HasSuffix(string(push.Consumed), "0000") || !strings.HasPrefix(body, string(push.Consumed)) {
		test.Fatalf("consumed = %q", push.Consumed)
	}

	// consumed + rest must give back the original body
	reader := strings.NewReader(body)
	push, readError = ReadCommands(reader)
	if readError != nil {
		test.Fatal(readError)
	}
	rest, _ := io.ReadAll(reader)
	if got := string(push.Consumed) + string(rest); got != body {
		test.Fatalf("body not preserved:\n%q\n%q", got, body)
	}
}

// Push options follow the commands when the client announces them; the
// pack data after them is not touched.
func TestReadPushOptions(test *testing.T) {
	command := zeroObjectID + " " + objectIDA + " refs/heads/agent/x"
	body := packetLine(command+"\x00report-status-v2 side-band-64k push-options agent=git/2.47.0\n") + "0000" +
		packetLine("ci.skip\n") + packetLine("merge_request.title=Agent change") + "0000" + "PACK...binary..."
	reader := strings.NewReader(body)
	push, readError := ReadCommands(reader)
	if readError != nil {
		test.Fatal(readError)
	}
	if !reflect.DeepEqual(push.Options, []string{"ci.skip", "merge_request.title=Agent change"}) || len(push.Updates) != 1 {
		test.Fatalf("got %+v", push)
	}
	rest, _ := io.ReadAll(reader)
	if string(rest) != "PACK...binary..." || string(push.Consumed)+string(rest) != body {
		test.Fatalf("rest %q, consumed %q", rest, push.Consumed)
	}

	// Announced without any option: an empty list.
	push, readError = ReadCommands(strings.NewReader(packetLine(command+"\x00push-options\n") + "0000" + "0000" + "PACK"))
	if readError != nil || len(push.Options) != 0 || !strings.HasSuffix(string(push.Consumed), "00000000") {
		test.Fatalf("no options: %+v %v", push, readError)
	}

	// Not announced: what follows the first flush is pack data.
	push, readError = ReadCommands(strings.NewReader(packetLine(command+"\x00report-status\n") + "0000" + packetLine("ci.skip\n") + "0000"))
	if readError != nil || len(push.Options) != 0 || !strings.HasSuffix(string(push.Consumed), command+"\x00report-status\n0000") {
		test.Fatalf("not announced: %+v %v", push, readError)
	}

	for name, broken := range map[string]string{
		"options never end":     packetLine(command+"\x00push-options\n") + "0000" + packetLine("ci.skip\n"),
		"pack instead":          packetLine(command+"\x00push-options\n") + "0000" + "PACK...binary...",
		"NUL in an option":      packetLine(command+"\x00push-options\n") + "0000" + packetLine("ci.skip\x00merge_request.create\n") + "0000",
		"line break in option":  packetLine(command+"\x00push-options\n") + "0000" + packetLine("topic=x\nci.skip\n") + "0000",
		"options on later line": packetLine(command+"\x00report-status\n") + packetLine(objectIDA+" "+objectIDB+" refs/heads/agent/y\x00push-options\n") + "0000" + packetLine("ci.skip\n") + "0000",
	} {
		if _, readError := ReadCommands(strings.NewReader(broken)); !errors.Is(readError, ErrorMalformed) {
			test.Errorf("%s: error = %v", name, readError)
		}
	}
}

// A shallow clone sends its shallow lines before the first command, which
// then carries the capabilities.
func TestReadCommandsFromShallowClone(test *testing.T) {
	body := packetLine("shallow "+objectIDB+"\n") +
		packetLine(zeroObjectID+" "+objectIDA+" refs/heads/agent/x\x00report-status push-options\n") + "0000" +
		packetLine("ci.skip\n") + "0000"
	push, readError := ReadCommands(strings.NewReader(body))
	if readError != nil {
		test.Fatal(readError)
	}
	if len(push.Updates) != 1 || push.Updates[0].Reference != "refs/heads/agent/x" || !reflect.DeepEqual(push.Options, []string{"ci.skip"}) {
		test.Fatalf("got %+v", push)
	}
	if _, readError = ReadCommands(strings.NewReader(packetLine("shallow "+objectIDB+"\x00push-options\n") + "0000")); !errors.Is(readError, ErrorMalformed) {
		test.Errorf("NUL in a shallow line: %v", readError)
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
		if _, readError := ReadCommands(strings.NewReader(testCase.body)); !errors.Is(readError, testCase.wantError) {
			test.Errorf("%d: error = %v, want %v", index, readError, testCase.wantError)
		}
	}
	large := bytes.Repeat([]byte(packetLine("shallow "+objectIDA+"\n")), MaxCommands/50)
	if _, readError := ReadCommands(bytes.NewReader(large)); !errors.Is(readError, ErrorTooLarge) {
		test.Errorf("large: %v", readError)
	}
	manyOptions := packetLine(zeroObjectID+" "+objectIDA+" refs/heads/agent/x\x00push-options\n") + "0000" + strings.Repeat(packetLine("topic="+strings.Repeat("x", 1000)+"\n"), 2*MaxCommands/1000)
	if _, readError := ReadCommands(strings.NewReader(manyOptions)); !errors.Is(readError, ErrorTooLarge) {
		test.Errorf("many options: %v", readError)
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

// Whatever the body, ReadCommands either refuses it or returns exactly what
// it read: the consumed bytes are the start of the body and read the same
// when parsed again, and nothing it returns holds a byte git would cut at.
func FuzzReadCommands(fuzzTarget *testing.F) {
	command := zeroObjectID + " " + objectIDA + " refs/heads/agent/x"
	fuzzTarget.Add([]byte(packetLine(command+"\x00report-status\n") + "0000PACK"))
	fuzzTarget.Add([]byte(packetLine(command+"\x00report-status push-options\n") + "0000" + packetLine("ci.skip\n") + "0000PACK"))
	fuzzTarget.Add([]byte(packetLine("shallow "+objectIDB+"\n") + packetLine(command+"\x00caps\n") + packetLine(objectIDA+" "+objectIDB+" refs/tags/v1\n") + "0000"))
	fuzzTarget.Add([]byte("0000"))
	fuzzTarget.Fuzz(func(test *testing.T, body []byte) {
		push, readError := ReadCommands(bytes.NewReader(body))
		if readError != nil {
			if len(push.Updates)+len(push.Options)+len(push.Consumed) != 0 {
				test.Fatalf("data returned with an error: %+v", push)
			}
			return
		}
		if !bytes.HasPrefix(body, push.Consumed) || len(push.Consumed) > MaxCommands {
			test.Fatalf("consumed %d bytes that are not the start of the body", len(push.Consumed))
		}
		again, againError := ReadCommands(bytes.NewReader(push.Consumed))
		if againError != nil || !reflect.DeepEqual(again, push) {
			test.Fatalf("consumed bytes read differently: %+v %v", again, againError)
		}
		for _, update := range push.Updates {
			if !ValidReference(update.Reference) || !strings.HasPrefix(update.Reference, "refs/") {
				test.Fatalf("reference %q", update.Reference)
			}
		}
		for _, option := range push.Options {
			if strings.ContainsAny(option, "\x00\n\r") {
				test.Fatalf("option %q", option)
			}
		}
	})
}
