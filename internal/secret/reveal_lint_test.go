// SPDX-License-Identifier: AGPL-3.0-or-later

package secret

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// revealAllowed lists the only files (relative to the repository root)
// that may call Reveal outside tests: the code that injects secrets and
// the code that builds redaction patterns from them.
var revealAllowed = map[string]bool{
	"internal/secret/secret.go": true,
	"internal/proxy/inject.go":  true,
	"internal/redact/redact.go": true,
}

func TestRevealOnlyInAllowedFiles(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == ".cache") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), ".Reveal()") && !revealAllowed[rel] {
			t.Errorf("%s calls Reveal(); only %v may", rel, revealAllowed)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
