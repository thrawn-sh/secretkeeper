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

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"version", []string{"version"}, 0, "secretkeeper dev\n", ""},
		{"version flag", []string{"-version"}, 0, "secretkeeper dev\n", ""},
		{"no command", nil, 2, "", "usage: secretkeeper"},
		{"unknown", []string{"frobnicate"}, 2, "", "unknown command"},
		{"help", []string{"help"}, 0, "usage: secretkeeper", ""},
		{"bad flag", []string{"check", "-nope"}, 2, "", "flag provided but not defined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr %q)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestToken(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"token"}, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if !regexp.MustCompile(`^token: skp_[A-Za-z0-9_-]{43}\ntoken_sha256: [0-9a-f]{64}\n$`).MatchString(stdout.String()) {
		t.Fatalf("%q", stdout.String())
	}
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "s")
	if err := os.WriteFile(sec, []byte("a-long-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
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
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"check", "-config", p}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "ok: 1 agents, 1 rules, 1 secrets") {
		t.Fatalf("%d %q %q", code, stdout.String(), stderr.String())
	}
	if err := os.WriteFile(p, []byte(strings.Replace(good, "methods:", "metods:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"check", "-config", p}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "metods") {
		t.Fatalf("%d %q", code, stderr.String())
	}
	if strings.Contains(stderr.String()+stdout.String(), "a-long-secret-value") {
		t.Fatal("secret printed")
	}
}

func TestFingerprint(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "x")
	_ = os.WriteFile(f, []byte("1"), 0o600)
	a := fingerprint([]string{f})
	_ = os.WriteFile(f, []byte("2"), 0o600)
	if fingerprint([]string{f}) == a {
		t.Fatal("change not detected")
	}
	_ = os.Remove(f)
	if fingerprint([]string{f}) == a {
		t.Fatal("removal not detected")
	}
}

func TestHealth(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"health", "-addr", "127.0.0.1:1"}, &stdout, &stderr); code != 1 {
		t.Fatalf("unreachable: %d %q", code, stderr.String())
	}
}
