// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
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
	if writeError := os.WriteFile(secretPath, []byte("a-long-enough-secret-value\n"), 0o600); writeError != nil {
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
	if strings.Contains(standardError.String()+standardOutput.String(), "a-long-enough-secret-value") {
		test.Fatal("secret printed")
	}
}

func TestHealth(test *testing.T) {
	var standardOutput, standardError bytes.Buffer
	if exitCode := run([]string{"health", "-addr", "127.0.0.1:1"}, &standardOutput, &standardError); exitCode != 1 {
		test.Fatalf("unreachable: %d %q", exitCode, standardError.String())
	}
}

func TestReportRefused(test *testing.T) {
	var logs bytes.Buffer
	registry := metrics.New()
	report := reportRefused(logging.New(&logs, logging.Options{}), registry, "proxy", 256)
	for range 12 {
		report(netip.MustParseAddr("10.89.1.10"))
	}
	report(netip.MustParseAddr("10.89.1.11"))
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	// Ten lines for the first source, then silence until the summary; the
	// second source is counted on its own.
	if len(lines) != 11 {
		test.Fatalf("%d lines, want 11:\n%s", len(lines), logs.String())
	}
	for _, want := range []string{`"event":"security.connection_limit"`, `"listener":"proxy"`, `"source":"10.89.1.10"`, `"limit":256`, `"reason":"connection_limit"`} {
		if !strings.Contains(lines[0], want) {
			test.Errorf("missing %s in %s", want, lines[0])
		}
	}
	if !strings.Contains(lines[10], `"source":"10.89.1.11"`) {
		test.Errorf("second source: %s", lines[10])
	}
	var written strings.Builder
	_, _ = registry.WriteTo(&written)
	if !strings.Contains(written.String(), `secretkeeper_connections_refused_total{listener="proxy"} 13`) {
		test.Errorf("counter:\n%s", written.String())
	}
}
