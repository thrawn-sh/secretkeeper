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
	mustGit(bare, "config", "receive.advertisePushOptions", "true")
	seed := test.TempDir()
	mustGit(seed, "init", "-q", "-b", "main")
	mustGit(seed, "commit", "-q", "--allow-empty", "-m", "init")
	mustGit(seed, "commit", "-q", "--allow-empty", "-m", "second")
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

	// A push option is refused unless the rule lists it: forges act on them.
	if output, pushError := git(work, "-c", headerOption, "push", "-q", "-o", "merge_request.create", "origin", "HEAD:refs/heads/agent/with-option"); pushError == nil {
		test.Fatalf("push with an option succeeded:\n%s", output)
	}
	if !strings.Contains(testHarness.logs.String(), `"reason":"push_option_not_allowed"`) || !strings.Contains(testHarness.logs.String(), `"option":"merge_request.create"`) {
		test.Errorf("refused push option not logged: %s", testHarness.logs.String())
	}
	if output, _ := git(bare, "rev-parse", "--verify", "-q", "agent/with-option"); strings.TrimSpace(output) != "" {
		test.Error("the push with an option reached the repository")
	}

	// A rule may list options; a trailing "*" stands for any rest.
	withOptions := newHarness(test, fmt.Sprintf(`services:
  - name: forge
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/forge
    private_cidrs: [127.0.0.1/32]
    inject:
      - basic: {user: x-access-token, password: "{secret}"}
    git:
      repos: [org/repo]
      fetch: true
      push_refs: [refs/heads/agent/*]
      push_options: [ci.skip, "topic=*"]
`, upstreamPort(upstream)), harnessOptions{roots: roots})
	optionsHeader := "http.extraHeader=Proxy-Authorization: Bearer " + withOptions.tokens["a"]
	optionsRemote := withOptions.proxyURL(upstream, "/org/repo.git")
	mustGit(work, "-c", optionsHeader, "push", "-q", "-o", "ci.skip", "-o", "topic=agent/change", optionsRemote, "HEAD:refs/heads/agent/with-option")
	if output, pushError := git(work, "-c", optionsHeader, "push", "-q", "-o", "ci.skip", "-o", "merge_request.create", optionsRemote, "HEAD:refs/heads/agent/other-option"); pushError == nil {
		test.Fatalf("push with an option that is not listed succeeded:\n%s", output)
	}

	// A shallow clone sends "shallow" lines before its first command.
	shallow := filepath.Join(test.TempDir(), "shallow")
	mustGit(root, "-c", headerOption, "clone", "-q", "--depth", "1", remote, shallow)
	if output, _ := git(shallow, "rev-parse", "--is-shallow-repository"); strings.TrimSpace(output) != "true" {
		test.Fatalf("clone is not shallow: %s", output)
	}
	mustGit(shallow, "commit", "-q", "--allow-empty", "-m", "from a shallow clone")
	mustGit(shallow, "-c", headerOption, "push", "-q", "origin", "HEAD:refs/heads/agent/shallow")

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

// A push is only forwarded when the proxy can read what it asks for: every
// Content-Encoding must be identity, and push options need the rule's leave.
func TestPushEncodingAndOptions(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, recorder, false)
	testHarness := newHarness(test, fmt.Sprintf(`services:
  - name: forge
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/forge
    private_cidrs: [127.0.0.1/32]
    inject:
      - basic: {user: x-access-token, password: "{secret}"}
    git:
      repos: [org/*]
      push_refs: [refs/heads/agent/*]
`, upstreamPort(upstream)), harnessOptions{roots: roots})
	packet := func(text string) string { return fmt.Sprintf("%04x%s", len(text)+4, text) }
	command := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " refs/heads/agent/x"
	plain := packet(command+"\x00report-status\n") + "0000PACK"
	withOption := packet(command+"\x00report-status push-options\n") + "0000" + packet("repo.private=false\n") + "0000PACK"

	testCases := []struct {
		name      string
		encodings []string
		body      string
		status    int
		reason    string
	}{
		{"no encoding", nil, plain, http.StatusOK, ""},
		{"identity", []string{"identity"}, plain, http.StatusOK, ""},
		{"gzip", []string{"gzip"}, plain, http.StatusForbidden, "push_encoded"},
		{"second line", []string{"identity", "gzip"}, plain, http.StatusForbidden, "push_encoded"},
		{"list", []string{"identity, gzip"}, plain, http.StatusForbidden, "push_encoded"},
		{"upper case", []string{"GZIP"}, plain, http.StatusForbidden, "push_encoded"},
		{"push option", nil, withOption, http.StatusForbidden, "push_option_not_allowed"},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			before, logsBefore := len(recorder.recorded()), len(testHarness.logs.String())
			request, _ := http.NewRequestWithContext(test.Context(), http.MethodPost, testHarness.proxyURL(upstream, "/org/repo.git/git-receive-pack"), strings.NewReader(testCase.body))
			request.Header["Content-Encoding"] = testCase.encodings
			response, _ := testHarness.send(request, "a")
			if response.StatusCode != testCase.status {
				test.Fatalf("status %d, want %d", response.StatusCode, testCase.status)
			}
			received := recorder.recorded()
			if testCase.status == http.StatusOK {
				if len(received) != before+1 || received[len(received)-1].body != testCase.body {
					test.Errorf("upstream did not get the body unchanged")
				}
				return
			}
			if len(received) != before {
				test.Error("refused push reached the upstream")
			}
			if logs := testHarness.logs.String()[logsBefore:]; !strings.Contains(logs, `"reason":"`+testCase.reason+`"`) {
				test.Errorf("reason %s not logged: %s", testCase.reason, logs)
			}
		})
	}
	if !strings.Contains(testHarness.logs.String(), `"option":"repo.private"`) || strings.Contains(testHarness.logs.String(), "private=false") {
		test.Errorf("option name (and only the name) expected in the log: %s", testHarness.logs.String())
	}
}
