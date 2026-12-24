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
func TestGitSmartHTTP(test *testing.T) {
	gitBinary, lookupError := exec.LookPath("git")
	if lookupError != nil {
		test.Skip("git not installed")
	}
	execPath, execPathError := exec.CommandContext(test.Context(), gitBinary, "--exec-path").Output()
	if execPathError != nil {
		test.Skip("git --exec-path failed")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, statError := os.Stat(backend); statError != nil {
		test.Skip("git-http-backend not installed")
	}

	root := test.TempDir()
	home := test.TempDir()
	environment := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}
	git := func(directory string, arguments ...string) (string, error) {
		command := exec.CommandContext(test.Context(), gitBinary, arguments...)
		command.Dir = directory
		command.Env = environment
		output, commandError := command.CombinedOutput()
		return string(output), commandError
	}
	mustGit := func(directory string, arguments ...string) {
		test.Helper()
		if output, commandError := git(directory, arguments...); commandError != nil {
			test.Fatalf("git %v: %v\n%s", arguments, commandError, output)
		}
	}
	bare := filepath.Join(root, "org", "repo.git")
	mustGit(root, "init", "-q", "--bare", "-b", "main", bare)
	mustGit(bare, "config", "http.receivepack", "true")
	seed := test.TempDir()
	mustGit(seed, "init", "-q", "-b", "main")
	mustGit(seed, "commit", "-q", "--allow-empty", "-m", "init")
	mustGit(seed, "push", "-q", bare, "main")

	var authorizationMutex sync.Mutex
	var receivedAuthorization []string
	backendHandler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	upstream, roots := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		authorizationMutex.Lock()
		receivedAuthorization = append(receivedAuthorization, request.Header.Get("Authorization"))
		authorizationMutex.Unlock()
		backendHandler.ServeHTTP(responseWriter, request)
	}), false)

	testHarness := newHarness(test, fmt.Sprintf(`services:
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
`, upstreamPort(upstream)), harnessOptions{roots: roots})

	remote := testHarness.proxyURL(upstream, "/org/repo.git")
	headerOption := "http.extraHeader=Proxy-Authorization: Bearer " + testHarness.tokens["a"]
	work := filepath.Join(test.TempDir(), "clone")
	mustGit(root, "-c", headerOption, "clone", "-q", remote, work)
	mustGit(work, "commit", "-q", "--allow-empty", "-m", "agent change")
	mustGit(work, "-c", headerOption, "push", "-q", "origin", "HEAD:refs/heads/agent/feature")

	if output, pushError := git(work, "-c", headerOption, "push", "-q", "origin", "HEAD:refs/heads/main"); pushError == nil {
		test.Fatalf("push to main succeeded:\n%s", output)
	}
	if !strings.Contains(testHarness.logs.String(), `"event":"security.git_ref_denied"`) || !strings.Contains(testHarness.logs.String(), `"ref":"refs/heads/main"`) {
		test.Errorf("denied push not logged: %s", testHarness.logs.String())
	}
	mainReference, _ := git(bare, "rev-parse", "main")
	agentReference, _ := git(bare, "rev-parse", "agent/feature")
	if mainReference == agentReference {
		test.Error("main was updated")
	}

	// Another repository is not covered by the rule.
	if output, cloneError := git(root, "-c", headerOption, "clone", "-q", testHarness.proxyURL(upstream, "/other/repo.git"), filepath.Join(test.TempDir(), "x")); cloneError == nil {
		test.Fatalf("clone of other repo succeeded:\n%s", output)
	}

	authorizationMutex.Lock()
	defer authorizationMutex.Unlock()
	if len(receivedAuthorization) == 0 {
		test.Fatal("no requests reached the backend")
	}
	for _, authorization := range receivedAuthorization {
		if !strings.HasPrefix(authorization, "Basic ") {
			test.Fatalf("basic auth not injected: %q", authorization)
		}
	}
}
