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

func TestRevealOnlyInAllowedFiles(test *testing.T) {
	root, absoluteError := filepath.Abs("../..")
	if absoluteError != nil {
		test.Fatal(absoluteError)
	}
	walkError := filepath.WalkDir(root, func(path string, entry fs.DirEntry, entryError error) error {
		if entryError != nil {
			return entryError
		}
		// Hidden directories: .git, caches and tool worktrees.
		if entry.IsDir() && path != root && strings.HasPrefix(entry.Name(), ".") {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		relative = filepath.ToSlash(relative)
		data, readError := os.ReadFile(path)
		if readError != nil {
			return readError
		}
		if strings.Contains(string(data), ".Reveal()") && !revealAllowed[relative] {
			test.Errorf("%s calls Reveal(); only %v may", relative, revealAllowed)
		}
		return nil
	})
	if walkError != nil {
		test.Fatal(walkError)
	}
}
