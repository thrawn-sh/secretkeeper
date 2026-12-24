// SPDX-License-Identifier: AGPL-3.0-or-later

package secret

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const canary = "canary-7f3a9d2e41b8"

func TestFormattingNeverReveals(test *testing.T) {
	secretValue := New("api", []byte(canary))
	var output strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		_, _ = fmt.Fprintf(&output, verb+"\n", secretValue)
	}
	_, _ = fmt.Fprintln(&output, secretValue, *secretValue, []*Value{secretValue},
		map[string]*Value{"key": secretValue}, struct{ Field *Value }{secretValue})
	encoded, _ := json.Marshal(map[string]any{"value": secretValue})
	output.Write(encoded)
	slog.New(slog.NewJSONHandler(&output, nil)).Info("message", "value", secretValue)
	slog.New(slog.NewTextHandler(&output, nil)).Info("message", "value", secretValue)
	if strings.Contains(output.String(), canary) {
		test.Fatalf("value leaked: %s", output.String())
	}
	if !strings.Contains(output.String(), "[REDACTED:api]") {
		test.Fatalf("redaction marker missing: %s", output.String())
	}
	if secretValue.Reveal() != canary {
		test.Fatal("Reveal returned the wrong value")
	}
}

func TestLoad(test *testing.T) {
	directory := test.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(directory, name)
		if writeError := os.WriteFile(path, []byte(content), 0o600); writeError != nil {
			test.Fatal(writeError)
		}
		return path
	}
	testCases := []struct {
		name      string
		content   string
		want      string
		wantError error
	}{
		{"plain", "abc123def", "abc123def", nil},
		{"lf", "abc123def\n", "abc123def", nil},
		{"crlf", "abc123def\r\n", "abc123def", nil},
		{"empty", "", "", ErrorEmpty},
		{"only-newline", "\n", "", ErrorEmpty},
		{"inner-lf", "abc\ndef", "", ErrorControlCharacter},
		{"two-lf", "abc\n\n", "", ErrorControlCharacter},
		{"nul", "abc\x00def", "", ErrorControlCharacter},
		{"too-large", strings.Repeat("a", MaxSize+1), "", ErrorTooLarge},
		{"max", strings.Repeat("a", MaxSize), strings.Repeat("a", MaxSize), nil},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			secretValue, loadError := Load(testCase.name, write(testCase.name, testCase.content))
			if !errors.Is(loadError, testCase.wantError) {
				test.Fatalf("error = %v, want %v", loadError, testCase.wantError)
			}
			if loadError == nil && secretValue.Reveal() != testCase.want {
				test.Fatalf("wrong value")
			}
			if loadError != nil && strings.Contains(loadError.Error(), "abc") {
				test.Fatalf("error contains the value: %v", loadError)
			}
		})
	}

	target := write("target", "linked-secret\n")
	link := filepath.Join(directory, "link")
	if linkError := os.Symlink(target, link); linkError != nil {
		test.Fatal(linkError)
	}
	if secretValue, loadError := Load("link", link); loadError != nil || secretValue.Reveal() != "linked-secret" {
		test.Fatalf("symlink: %v", loadError)
	}
	if _, loadError := Load("missing", filepath.Join(directory, "nope")); loadError == nil || !strings.Contains(loadError.Error(), "does not exist") {
		test.Fatalf("missing file: %v", loadError)
	}
}

func TestFromEnvironment(test *testing.T) {
	environment := map[string]string{
		"PLAIN": "abc123def", "LF": "abc123def\n", "EMPTY": "", "INNER": "abc\ndef",
		"LARGE": strings.Repeat("a", MaxSize+1),
	}
	lookup := func(variable string) (string, bool) {
		value, found := environment[variable]
		return value, found
	}
	testCases := []struct {
		variable  string
		want      string
		wantError error
	}{
		{"PLAIN", "abc123def", nil},
		{"LF", "abc123def", nil},
		{"EMPTY", "", ErrorEmpty},
		{"INNER", "", ErrorControlCharacter},
		{"LARGE", "", ErrorTooLarge},
		{"MISSING", "", ErrorNotSet},
	}
	for _, testCase := range testCases {
		secretValue, loadError := FromEnvironment("name", testCase.variable, lookup)
		if !errors.Is(loadError, testCase.wantError) {
			test.Fatalf("%s: error = %v, want %v", testCase.variable, loadError, testCase.wantError)
		}
		if loadError == nil && (secretValue.Reveal() != testCase.want || secretValue.Name() != "name") {
			test.Fatalf("%s: wrong value", testCase.variable)
		}
		if loadError != nil && strings.Contains(loadError.Error(), "abc") {
			test.Fatalf("%s: error contains the value: %v", testCase.variable, loadError)
		}
	}
}
