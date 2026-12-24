// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"fmt"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestGitSmartHTTP runs a real git client through the proxy against
// git-http-backend: clone, push to an allowed ref, push to a denied ref.
func TestGitSmartHTTP(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	out, err := exec.CommandContext(t.Context(), gitBin, "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path failed")
	}
	backend := filepath.Join(strings.TrimSpace(string(out)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git-http-backend not installed")
	}

	root := t.TempDir()
	home := t.TempDir()
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}
	git := func(dir string, args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), gitBin, args...)
		cmd.Dir = dir
		cmd.Env = env
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	must := func(dir string, args ...string) {
		t.Helper()
		if out, err := git(dir, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	bare := filepath.Join(root, "org", "repo.git")
	must(root, "init", "-q", "--bare", "-b", "main", bare)
	must(bare, "config", "http.receivepack", "true")
	seed := t.TempDir()
	must(seed, "init", "-q", "-b", "main")
	must(seed, "commit", "-q", "--allow-empty", "-m", "init")
	must(seed, "push", "-q", bare, "main")

	var authMu sync.Mutex
	var sawAuth []string
	backendHandler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	up, roots := tlsUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authMu.Lock()
		sawAuth = append(sawAuth, r.Header.Get("Authorization"))
		authMu.Unlock()
		backendHandler.ServeHTTP(w, r)
	}), false)

	h := newHarness(t, fmt.Sprintf(`services:
  - name: forge
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/forge
    private_cidrs: [127.0.0.1/32]
    inject:
      - basic: {user: x-access-token, password: "{secret}"}
    rules:
      - name: git
        git:
          repos: [org/*]
          fetch: true
          push_refs: [refs/heads/agent/*]
`, port(up)), harnessOpts{roots: roots})

	remote := h.url(up, "/org/repo.git")
	hdr := "http.extraHeader=Proxy-Authorization: Bearer " + h.tokens["a"]
	work := filepath.Join(t.TempDir(), "clone")
	must(root, "-c", hdr, "clone", "-q", remote, work)
	must(work, "commit", "-q", "--allow-empty", "-m", "agent change")
	must(work, "-c", hdr, "push", "-q", "origin", "HEAD:refs/heads/agent/feature")

	if out, err := git(work, "-c", hdr, "push", "-q", "origin", "HEAD:refs/heads/main"); err == nil {
		t.Fatalf("push to main succeeded:\n%s", out)
	}
	if !strings.Contains(h.logs.String(), `"event":"security.git_ref_denied"`) || !strings.Contains(h.logs.String(), `"ref":"refs/heads/main"`) {
		t.Errorf("denied push not logged: %s", h.logs.String())
	}
	mainRef, _ := git(bare, "rev-parse", "main")
	agentRef, _ := git(bare, "rev-parse", "agent/feature")
	if mainRef == agentRef {
		t.Error("main was updated")
	}

	// Another repository is not covered by the rule.
	if out, err := git(root, "-c", hdr, "clone", "-q", h.url(up, "/other/repo.git"), filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatalf("clone of other repo succeeded:\n%s", out)
	}

	authMu.Lock()
	defer authMu.Unlock()
	if len(sawAuth) == 0 {
		t.Fatal("no requests reached the backend")
	}
	for _, a := range sawAuth {
		if !strings.HasPrefix(a, "Basic ") {
			t.Fatalf("basic auth not injected: %q", a)
		}
	}
}
