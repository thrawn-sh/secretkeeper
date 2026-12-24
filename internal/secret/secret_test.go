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

func TestFormattingNeverReveals(t *testing.T) {
	v := New("api", []byte(canary))
	var sb strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		_, _ = fmt.Fprintf(&sb, verb+"\n", v)
	}
	_, _ = fmt.Fprintln(&sb, v, *v, []*Value{v}, map[string]*Value{"k": v}, struct{ S *Value }{v})
	j, _ := json.Marshal(map[string]any{"v": v})
	sb.Write(j)
	h := slog.NewJSONHandler(&sb, nil)
	slog.New(h).Info("x", "v", v)
	slog.New(slog.NewTextHandler(&sb, nil)).Info("x", "v", v)
	if strings.Contains(sb.String(), canary) {
		t.Fatalf("value leaked: %s", sb.String())
	}
	if !strings.Contains(sb.String(), "[REDACTED:api]") {
		t.Fatalf("redaction marker missing: %s", sb.String())
	}
	if v.Reveal() != canary {
		t.Fatal("Reveal returned the wrong value")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := []struct {
		name    string
		content string
		want    string
		err     error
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
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := Load(tt.name, write(tt.name, tt.content))
			if !errors.Is(err, tt.err) {
				t.Fatalf("err = %v, want %v", err, tt.err)
			}
			if err == nil && v.Reveal() != tt.want {
				t.Fatalf("wrong value")
			}
			if err != nil && strings.Contains(err.Error(), "abc") {
				t.Fatalf("error contains the value: %v", err)
			}
		})
	}

	target := write("target", "linked-secret\n")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if v, err := Load("link", link); err != nil || v.Reveal() != "linked-secret" {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Load("missing", filepath.Join(dir, "nope")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing file: %v", err)
	}
}
