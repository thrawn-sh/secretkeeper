// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRun(test *testing.T) {
	testCases := []struct {
		name               string
		arguments          []string
		wantExitCode       int
		wantStandardOutput string
		wantStandardError  string
	}{
		{"version", []string{"version"}, 0, "secretkeeper dev\n", ""},
		{"version flag", []string{"-version"}, 0, "secretkeeper dev\n", ""},
		{"no command", nil, 2, "", "usage: secretkeeper"},
		{"unknown", []string{"frobnicate"}, 2, "", "unknown command"},
		{"help", []string{"help"}, 0, "usage: secretkeeper", ""},
		{"bad flag", []string{"check", "-nope"}, 2, "", "flag provided but not defined"},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			var standardOutput, standardError bytes.Buffer
			if exitCode := run(testCase.arguments, &standardOutput, &standardError); exitCode != testCase.wantExitCode {
				test.Errorf("exit code = %d, want %d (stderr %q)", exitCode, testCase.wantExitCode, standardError.String())
			}
			if !strings.Contains(standardOutput.String(), testCase.wantStandardOutput) {
				test.Errorf("stdout = %q, want %q", standardOutput.String(), testCase.wantStandardOutput)
			}
			if !strings.Contains(standardError.String(), testCase.wantStandardError) {
				test.Errorf("stderr = %q, want %q", standardError.String(), testCase.wantStandardError)
			}
		})
	}
}

func TestToken(test *testing.T) {
	var standardOutput, standardError bytes.Buffer
	if exitCode := run([]string{"token"}, &standardOutput, &standardError); exitCode != 0 {
		test.Fatal(standardError.String())
	}
	if !regexp.MustCompile(`^token: skp_[A-Za-z0-9_-]{43}\ntoken_sha256: [0-9a-f]{64}\n$`).MatchString(standardOutput.String()) {
		test.Fatalf("%q", standardOutput.String())
	}
}

func TestCheck(test *testing.T) {
	directory := test.TempDir()
	secretPath := filepath.Join(directory, "s")
	if writeError := os.WriteFile(secretPath, []byte("a-long-secret-value\n"), 0o600); writeError != nil {
		test.Fatal(writeError)
	}
	good := `version: 1
agents:
  a: {token_sha256: "` + strings.Repeat("a", 64) + `"}
services:
  - name: s
    agents: [a]
    target: https://api.example.com:443
    secret: s
    inject: [{header: X-Api-Key, value: "{secret}"}]
    methods: [POST]
    paths: [/v1/messages]
`
	configurationPath := filepath.Join(directory, "c.yaml")
	if writeError := os.WriteFile(configurationPath, []byte(good), 0o600); writeError != nil {
		test.Fatal(writeError)
	}
	var standardOutput, standardError bytes.Buffer
	if exitCode := run([]string{"check", "-config", configurationPath}, &standardOutput, &standardError); exitCode != 0 ||
		!strings.Contains(standardOutput.String(), "ok: 1 agents, 1 rules, 1 secrets") {
		test.Fatalf("%d %q %q", exitCode, standardOutput.String(), standardError.String())
	}
	if writeError := os.WriteFile(configurationPath, []byte(strings.Replace(good, "methods:", "metods:", 1)), 0o600); writeError != nil {
		test.Fatal(writeError)
	}
	standardOutput.Reset()
	standardError.Reset()
	if exitCode := run([]string{"check", "-config", configurationPath}, &standardOutput, &standardError); exitCode != 1 ||
		!strings.Contains(standardError.String(), "metods") {
		test.Fatalf("%d %q", exitCode, standardError.String())
	}
	if strings.Contains(standardError.String()+standardOutput.String(), "a-long-secret-value") {
		test.Fatal("secret printed")
	}
}

func TestFingerprint(test *testing.T) {
	directory := test.TempDir()
	file := filepath.Join(directory, "x")
	_ = os.WriteFile(file, []byte("1"), 0o600)
	original := fingerprint([]string{file})
	_ = os.WriteFile(file, []byte("2"), 0o600)
	if fingerprint([]string{file}) == original {
		test.Fatal("change not detected")
	}
	_ = os.Remove(file)
	if fingerprint([]string{file}) == original {
		test.Fatal("removal not detected")
	}
}

func TestHealth(test *testing.T) {
	var standardOutput, standardError bytes.Buffer
	if exitCode := run([]string{"health", "-addr", "127.0.0.1:1"}, &standardOutput, &standardError); exitCode != 1 {
		test.Fatalf("unreachable: %d %q", exitCode, standardError.String())
	}
}
