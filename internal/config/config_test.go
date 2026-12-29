// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

const (
	hashPersonal = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashWork     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func fakeOptions() Options {
	return Options{
		LoadSecret: func(name, secretPath string) (*secret.Value, error) {
			if strings.Contains(secretPath, "missing") {
				return nil, errors.New("secret \"" + name + "\": file does not exist")
			}
			return secret.New(name, []byte("value-of-"+filepath.Base(secretPath)+"-long-enough")), nil
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
}

const header = `
version: 1
agents:
  personal: {token_sha256: "` + hashPersonal + `"}
  work: {token_sha256: "` + hashWork + `", sources: [10.0.0.11, 10.1.0.0/16]}
`

func mustParse(test *testing.T, services string) *Config {
	test.Helper()
	configuration, loadError := Parse([]byte(header+services), "/etc/secretkeeper", fakeOptions())
	if loadError != nil {
		test.Fatalf("parse: %v", loadError)
	}
	return configuration
}

func parseErrorText(test *testing.T, document string) string {
	test.Helper()
	_, loadError := Parse([]byte(document), "/etc/secretkeeper", fakeOptions())
	if loadError == nil {
		test.Fatalf("expected an error for:\n%s", document)
	}
	return loadError.Error()
}

// exampleDocument is config.example.yaml with token hashes for its placeholders.
func exampleDocument(test *testing.T) string {
	test.Helper()
	data, readError := os.ReadFile("../../config.example.yaml")
	if readError != nil {
		test.Fatal(readError)
	}
	placeholderCount := 0
	return regexp.MustCompile(`"<sha256 of the agent token>"`).ReplaceAllStringFunc(string(data), func(string) string {
		placeholderCount++
		return `"` + strings.Repeat(string(rune('a'+placeholderCount)), 64) + `"`
	})
}

func TestExampleConfig(test *testing.T) {
	configuration, loadError := Parse([]byte(exampleDocument(test)), ".", fakeOptions())
	if loadError != nil {
		test.Fatal(loadError)
	}
	if len(configuration.Rules) < 10 {
		test.Fatalf("only %d rules", len(configuration.Rules))
	}
	// The example is what people copy: it must not start with a warning.
	for _, warning := range configuration.Warnings {
		test.Errorf("the example warns: %s", warning)
	}
}

// TestExampleRequests pins what the example grants and what stays outside.
func TestExampleRequests(test *testing.T) {
	configuration, loadError := Parse([]byte(exampleDocument(test)), ".", fakeOptions())
	if loadError != nil {
		test.Fatal(loadError)
	}
	testCases := []struct{ agent, method, proxyPath, rule string }{
		{"personal", "POST", "/https/api.anthropic.com/443/v1/messages", "anthropic"},
		{"personal", "POST", "/https/api.anthropic.com/443/v1/messages/count_tokens", "anthropic"},
		{"personal", "GET", "/https/api.anthropic.com/443/v1/files", ""},
		{"work", "POST", "/https/api.anthropic.com/443/v1/messages", ""},
		{"work", "POST", "/https/llm-gateway.example.com/443/v1/messages", "llm-gateway"},
		{"personal", "POST", "/https/api.openai.com/443/v1/responses", "openai/generate"},
		{"personal", "POST", "/https/api.openai.com/443/v1/chat/completions", "openai/generate"},
		{"personal", "GET", "/https/api.openai.com/443/v1/models", "openai/models"},
		{"personal", "GET", "/https/api.openai.com/443/v1/responses", ""},
		{"personal", "POST", "/https/api.openai.com/443/v1/files", ""},
		{"personal", "GET", "/https/api.openai.com/443/v1/organization/admin_api_keys", ""},
		{"personal", "POST", "/https/generativelanguage.googleapis.com/443/v1beta/models/gemini-pro:streamGenerateContent?alt=sse", "gemini"},
		{"personal", "POST", "/https/generativelanguage.googleapis.com/443/v1beta/files", ""},
		{"personal", "GET", "/https/generativelanguage.googleapis.com/443/v1beta/models/gemini-pro", ""},
		// Forges: the listed reads, nothing else the token could do.
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool", "gitea/api-read"},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/issues?state=open", "gitea/api-read"},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/issues/7/comments", "gitea/api-read"},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/pulls/3/files", "gitea/api-read"},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/commits/main/status", "gitea/api-read"},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos/example-org/tool/issues", "gitea/api-issues"},
		{"personal", "PATCH", "/https/git.example.com/443/api/v1/repos/example-org/tool/issues/7", "gitea/api-issues"},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/hooks", ""},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/raw/deploy.env", ""},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/archive/main.zip", ""},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool/actions/variables", ""},
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos/other-org/tool/issues", ""},
		{"personal", "GET", "/https/git.example.com/443/api/v1/admin/users", ""},
		{"personal", "GET", "/https/git.example.com/443/api/v1/user/repos", ""},
		{"personal", "DELETE", "/https/git.example.com/443/api/v1/repos/example-org/tool", ""},
		{"work", "GET", "/https/git.example.com/443/api/v1/repos/example-org/tool", ""},
		{"personal", "GET", "/https/api.github.com/443/repos/example-org/tool/pulls/3/files", "github/api-read"},
		{"personal", "GET", "/https/api.github.com/443/repos/example-org/tool/commits/main/check-runs", "github/api-read"},
		{"personal", "POST", "/https/api.github.com/443/repos/example-org/tool/pulls", "github/api-write"},
		{"personal", "GET", "/https/api.github.com/443/repos/example-org/tool/contents/deploy.env", ""},
		{"personal", "GET", "/https/api.github.com/443/repos/example-org/tool/secret-scanning/alerts", ""},
		{"personal", "GET", "/https/api.github.com/443/repos/example-org/tool/actions/variables", ""},
		{"personal", "GET", "/https/api.github.com/443/repos/other-org/tool/issues", ""},
		{"personal", "GET", "/https/api.github.com/443/user/repos", ""},
		{"personal", "POST", "/https/api.github.com/443/graphql", ""},
		{"personal", "GET", "/https/raw.githubusercontent.com/443/example-org/tool/main/README.md", "github/downloads"},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42", "gitlab/api-read"},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/example-group%2Ftool/issues", "gitlab/api-read"},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/merge_requests/5/changes", "gitlab/api-read"},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/pipelines/9", "gitlab/api-read"},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/pipelines/9/jobs", "gitlab/api-read"},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/pipelines/9/variables", ""},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/variables", ""},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/jobs/11/trace", ""},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/projects/42/repository/files/deploy.env/raw", ""},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/groups/7/variables", ""},
		{"personal", "GET", "/https/gitlab.com/443/api/v4/personal_access_tokens", ""},
		{"personal", "POST", "/https/gitlab.com/443/api/v4/projects/42/issues", ""},
		{"work", "GET", "/https/dev.azure.com/443/example-org/example-project/_apis/git/repositories", "azure-devops/api-read"},
		{"work", "GET", "/https/dev.azure.com/443/example-org/example-project/_apis/wit/workitems/12", "azure-devops/api-read"},
		{"work", "GET", "/https/dev.azure.com/443/example-org/example-project/_apis/distributedtask/variablegroups", ""},
		{"work", "GET", "/https/dev.azure.com/443/example-org/other-project/_apis/git/repositories", ""},
		{"work", "GET", "/https/dev.azure.com/443/example-org/_apis/projects", ""},
		{"personal", "GET", "/https/dev.azure.com/443/example-org/example-project/_apis/git/repositories", ""},
		// Notes: read everything, write the agent's folder only.
		{"personal", "GET", "/https/notes.example.com/443/.fs/index.md", "silverbullet/read"},
		{"personal", "GET", "/https/notes.example.com/443/.fs/Agent/todo.md", "silverbullet/own-folder"},
		{"personal", "PUT", "/https/notes.example.com/443/.fs/Agent/todo.md", "silverbullet/own-folder"},
		{"personal", "PUT", "/https/notes.example.com/443/.fs/index.md", ""},
		{"personal", "DELETE", "/https/notes.example.com/443/.fs/Agent/todo.md", ""},
	}
	for _, testCase := range testCases {
		match, deny := configuration.Match(makeRequest(testCase.agent, testCase.method, testCase.proxyPath))
		got := ""
		if match != nil {
			got = match.Rule.ID
		}
		if got != testCase.rule {
			test.Errorf("%s %s %s = %q (%s), want %q", testCase.agent, testCase.method, testCase.proxyPath, got, deny, testCase.rule)
		}
	}
}

func TestStrictYAML(test *testing.T) {
	testCases := []struct{ document, want string }{
		{header + "services: []\nunknown: 1\n", "field unknown not found"},
		{header + "services:\n  - name: a\n    metods: [GET]\n", "field metods not found"},
		{header + "x: &a 1\n", "anchors"},
		{header + "services:\n  - name: a\n    agents: *personal\n", "anchor"},
		{header + "services: !!seq []\n", "tags"},
		{header + "version: 1\n", "duplicate key"},
		{header + "egress:\n  default: no\n", "ambiguous value"},
		{header + "---\nversion: 1\n", "more than one YAML document"},
		{"", "empty configuration"},
		{header + "services:\n  - <<: {name: a}\n", "merge keys"},
	}
	for _, testCase := range testCases {
		got := parseErrorText(test, testCase.document)
		if !strings.Contains(got, testCase.want) {
			test.Errorf("error %q does not contain %q", got, testCase.want)
		}
		if strings.Contains(got, "errors:") || strings.Contains(got, "config.") {
			test.Errorf("error %q shows YAML library internals", got)
		}
	}
}

func TestMaxConcurrentRequests(test *testing.T) {
	services := "services:\n  - {name: a, agents: [personal], target: \"https://a.example.com:443\", methods: [GET], paths: [/]}\n"
	document := strings.Replace(header, "work: {token_sha256: \""+hashWork+"\"", "work: {max_concurrent_requests: 3, token_sha256: \""+hashWork+"\"", 1) + services
	configuration, loadError := Parse([]byte(document), "/etc/secretkeeper", fakeOptions())
	if loadError != nil {
		test.Fatal(loadError)
	}
	if limit := configuration.agentsByName["personal"].MaxConcurrentRequests; limit != DefaultMaxConcurrentRequests {
		test.Errorf("default limit %d", limit)
	}
	if limit := configuration.agentsByName["work"].MaxConcurrentRequests; limit != 3 {
		test.Errorf("limit %d", limit)
	}
	for _, invalid := range []string{"0", "-1", "10001"} {
		broken := strings.Replace(document, "max_concurrent_requests: 3", "max_concurrent_requests: "+invalid, 1)
		if text := parseErrorText(test, broken); !strings.Contains(text, "max_concurrent_requests must be between") {
			test.Errorf("%s: %s", invalid, text)
		}
	}
}

func TestMaxRequestsPerMinute(test *testing.T) {
	services := "services:\n  - {name: a, agents: [personal], target: \"https://a.example.com:443\", methods: [GET], paths: [/]}\n"
	document := strings.Replace(header, "work: {token_sha256: \""+hashWork+"\"", "work: {max_requests_per_minute: 90, token_sha256: \""+hashWork+"\"", 1) + services
	configuration, loadError := Parse([]byte(document), "/etc/secretkeeper", fakeOptions())
	if loadError != nil {
		test.Fatal(loadError)
	}
	if rate := configuration.agentsByName["personal"].MaxRequestsPerMinute; rate != DefaultMaxRequestsPerMinute {
		test.Errorf("default rate %d", rate)
	}
	if rate := configuration.agentsByName["work"].MaxRequestsPerMinute; rate != 90 {
		test.Errorf("rate %d", rate)
	}
	for _, invalid := range []string{"0", "-1", "1000001"} {
		broken := strings.Replace(document, "max_requests_per_minute: 90", "max_requests_per_minute: "+invalid, 1)
		if text := parseErrorText(test, broken); !strings.Contains(text, "max_requests_per_minute must be between") {
			test.Errorf("%s: %s", invalid, text)
		}
	}
}

func TestLoadChecks(test *testing.T) {
	withServices := func(services string) string { return header + "services:\n" + services }
	testCases := []struct{ document, want string }{
		{strings.Replace(header, "version: 1", "version: 2", 1) + "services: []", "version: must be 1"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
`), "service without grant"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    rules: []
`), "rules is empty"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
    rules: [{name: r, methods: [GET], paths: [/x]}]
`), "use one form"},
		{withServices(`  - name: a
    agents: [nobody]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
`), "unknown agent"},
		{withServices(`  - name: a
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
`), "no agents"},
		{withServices(`  - name: a
    agents: [personal]
    methods: [GET]
    paths: [/]
`), "no target"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com
    methods: [GET]
    paths: [/]
`), "port is required"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443/path
    methods: [GET]
    paths: [/]
`), "without path"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "{secret} needs secret"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    secret: /run/secrets/missing
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "file does not exist"},
		{withServices(`  - name: a
    agents: [personal]
    target: http://a.example.com:80
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "secret over http/ws"},
		{withServices(`  - name: a
    agents: [personal]
    target: "https://**.example.com:443"
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "broad_secret"},
		{withServices(`  - name: a
    agents: [personal]
    target: "https://*.com:443"
    methods: [GET]
    paths: [/]
`), "public suffix"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: Host, value: x}]
    methods: [GET]
    paths: [/]
`), "cannot be injected"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: Proxy-Authorization, value: x}]
    methods: [GET]
    paths: [/]
`), "cannot be injected"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "x"}, {basic: {user: u, password: "{secret}"}}]
    methods: [GET]
    paths: [/]
`), "Authorization injected twice"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: X-A, query: a, value: x}]
    methods: [GET]
    paths: [/]
`), "exactly one of"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: X-A, value: "{secrets}"}]
    methods: [GET]
    paths: [/]
`), "unknown placeholder"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [get]
    paths: [/]
`), "upper-case"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/a/../b]
`), "dot segment"},
		// with path parameters, as a request with such a segment is refused
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: ["/a/..;x/b"]
`), "dot segment"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: []
    git: {repos: ["org/..;x"], fetch: true}
`), "dot segment"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/a*/b]
`), "whole segment"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
`), "methods and paths must both"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    git: {repos: [org/*]}
`), "git grants nothing"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    git: {repos: [org/*], push_refs: [heads/x]}
`), "must start with refs/"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
  - name: a
    agents: [personal]
    target: https://b.example.com:443
    methods: [GET]
    paths: [/]
`), "duplicate service name"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    rules:
      - {name: r, methods: [GET], paths: [/]}
      - {name: r, methods: [POST], paths: [/]}
`), "duplicate rule name"},
		{withServices(`  - name: a
    agents: [personal, work]
    target: https://a.example.com:443
    methods: [GET, POST]
    paths: [/api/]
  - name: b
    agents: [work]
    target: https://a.example.com:443
    methods: [POST]
    paths: [/api/]
`), "overlap equally specific"},
		{withServices(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    rules:
      - {name: r1, git: {repos: [org/*], fetch: true}}
      - {name: r2, git: {repos: ["org/*.git"], fetch: true}}
`), "git repos"},
		{strings.Replace(header, hashWork, hashPersonal, 1) + "services: []", "same token"},
		{strings.Replace(header, hashWork, "xyz", 1) + "services: []", "64 hex digits"},
		{header + "listen: {metrics_token_sha256: xyz}\nservices: []", "listen.metrics_token_sha256: must be 64 hex digits"},
		{header + "listen: {metrics_token_sha256: \"" + hashWork + "\"}\nservices: []", "listen.metrics_token_sha256: same token as agent work"},
	}
	for _, testCase := range testCases {
		if got := parseErrorText(test, testCase.document); !strings.Contains(got, testCase.want) {
			test.Errorf("error does not contain %q:\n%s", testCase.want, got)
		}
	}
}

func TestErrorsNeverContainSecretValues(test *testing.T) {
	options := fakeOptions()
	_, loadError := Parse([]byte(header+`services:
  - name: a
    agents: [personal]
    target: http://a.example.com:80
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "/", options)
	if loadError == nil || strings.Contains(loadError.Error(), "value-of-a-long-enough") {
		test.Fatalf("loadError = %v", loadError)
	}
}

const sample = `services:
  - name: gitea
    agents: [personal]
    target: https://git.example.com:443
    secret: /run/secrets/gitea
    inject:
      - header: Authorization
        value: "token {secret}"
    rules:
      - name: api-read
        methods: [GET]
        paths: [/api/v1/]
      - name: issues
        methods: [POST]
        paths: [/api/v1/repos/org/*/issues]
      - name: git
        git:
          repos: [org/*]
          fetch: true
          push_refs: [refs/heads/agent/*]
  - name: wild
    agents: [personal]
    targets: ["https://*.example.com:443", "https://**.example.com:443"]
    inject: []
    methods: [GET]
    paths: [/]
  - name: work-gitea
    agents: [work]
    target: https://git.example.com:443
    secrets: {api: /run/secrets/w}
    inject: [{header: Authorization, value: "token {secret.api}"}]
    methods: ["*"]
    paths: [/]
`

func makeRequest(agent, method, proxyPath string) Request {
	requestTarget, loadError := target.Parse(proxyPath)
	if loadError != nil {
		panic(loadError)
	}
	return Request{Agent: agent, Method: method, Target: requestTarget}
}

func TestMatch(test *testing.T) {
	configuration := mustParse(test, sample)
	testCases := []struct {
		agent, method, proxyPath string
		rule                     string
		deny                     string
	}{
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos", "gitea/api-read", ""},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos", "", DenyNoRule},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos/org/x/issues", "gitea/issues", ""},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos/other/x/issues", "", DenyNoRule},
		// gitea's rules decide for git.example.com; /api/v1/ does not cover /api/v1
		{"personal", "GET", "/https/git.example.com/443/api/v1", "", DenyShadowed},
		{"personal", "GET", "/wss/git.example.com/443/api/v1/x", "gitea/api-read", ""},
		{"personal", "GET", "/https/git.example.com/8443/api/v1/x", "", DenyNoRule},
		{"personal", "GET", "/http/git.example.com/443/api/v1/x", "", DenyNoRule},
		// git
		{"personal", "GET", "/https/git.example.com/443/org/repo.git/info/refs?service=git-upload-pack", "gitea/git", ""},
		{"personal", "POST", "/https/git.example.com/443/org/repo.git/git-receive-pack", "gitea/git", ""},
		{"personal", "POST", "/https/git.example.com/443/other/repo.git/git-upload-pack", "", DenyNoRule},
		{"personal", "GET", "/https/git.example.com/443/org/repo.git/info/refs", "", DenyNoRule},
		// the "*" host rule is more specific than "**" for one level
		{"personal", "GET", "/https/a.example.com/443/x", "wild", ""},
		{"personal", "GET", "/https/a.b.example.com/443/x", "wild", ""},
		{"personal", "GET", "/https/example.com/443/x", "", DenyNoRule},
		// exact host before wildcard: gitea does not grant GET /, the wildcard stays out
		{"personal", "GET", "/https/git.example.com/443/", "", DenyShadowed},
		// zones
		{"work", "GET", "/https/git.example.com/443/api/v1/repos", "work-gitea", ""},
		{"work", "DELETE", "/https/git.example.com/443/anything", "work-gitea", ""},
		{"work", "GET", "/https/git.example.com/443/org/repo.git/info/refs?service=git-upload-pack", "", DenyNoRule},
		// a broad rule never covers a push, whatever the spelling
		{"work", "POST", "/https/git.example.com/443/org/repo.git/git-receive-pack/", "", DenyNoRule},
		{"work", "POST", "/https/git.example.com/443/org/repo.git/GIT-RECEIVE-PACK", "", DenyNoRule},
		{"personal", "POST", "/https/git.example.com/443/org/repo.git/git-receive-pack/", "gitea/git", ""},
		{"work", "GET", "/https/a.example.com/443/x", "", DenyNoRule},
		{"nobody", "GET", "/https/a.example.com/443/x", "", DenyNoRule},
	}
	for _, testCase := range testCases {
		match, deny := configuration.Match(makeRequest(testCase.agent, testCase.method, testCase.proxyPath))
		got := ""
		if match != nil {
			got = match.Rule.ID
		}
		if got != testCase.rule || deny != testCase.deny {
			test.Errorf("%s %s %s = %q %q, want %q %q", testCase.agent, testCase.method, testCase.proxyPath, got, deny, testCase.rule, testCase.deny)
		}
	}
}

// Explain names, for every rule of the agent, the first check it fails.
func TestExplain(test *testing.T) {
	configuration := mustParse(test, sample)
	testCases := []struct {
		agent, method, proxyPath string
		want                     string
	}{
		// a method no grant has, a path no grant fits
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos",
			"gitea/api-read=method gitea/issues=path gitea/git=git_only wild=method"},
		{"personal", "DELETE", "/https/git.example.com/443/api/v1/repos",
			"gitea/api-read=method gitea/issues=method gitea/git=git_only wild=method"},
		// port and scheme
		{"personal", "GET", "/https/git.example.com/8443/api/v1/x",
			"gitea/api-read=port gitea/issues=port gitea/git=port wild=port"},
		{"personal", "GET", "/http/git.example.com/443/api/v1/x",
			"gitea/api-read=scheme gitea/issues=scheme gitea/git=scheme wild=scheme"},
		// the host has rules of its own: the wildcard rule would allow
		{"personal", "GET", "/https/git.example.com/443/",
			"gitea/api-read=path gitea/issues=method gitea/git=git_only wild=host_shadowed"},
		// git: no repository fits, the operation is not granted, no git rule
		{"personal", "POST", "/https/git.example.com/443/other/repo.git/git-upload-pack",
			"gitea/api-read=not_git gitea/issues=not_git gitea/git=git_repository wild=not_git"},
		{"work", "GET", "/https/git.example.com/443/org/repo.git/info/refs?service=git-upload-pack",
			"work-gitea=not_git"},
		// allowed: one rule allows; the wildcard rule would, but the host has its own
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos",
			"gitea/api-read=allows gitea/issues=method gitea/git=git_only wild=host_shadowed"},
		{"personal", "GET", "/https/a.example.com/443/x",
			"gitea/api-read=host gitea/issues=host gitea/git=host wild=allows"},
		// a host that no rule has
		{"personal", "GET", "/https/other.example.net/443/x",
			"gitea/api-read=host gitea/issues=host gitea/git=host wild=host"},
		// an agent without rules
		{"nobody", "GET", "/https/a.example.com/443/x", ""},
	}
	for _, testCase := range testCases {
		var got []string
		for _, finding := range configuration.Explain(makeRequest(testCase.agent, testCase.method, testCase.proxyPath)) {
			got = append(got, finding.Rule+"="+finding.Reason)
		}
		if strings.Join(got, " ") != testCase.want {
			test.Errorf("%s %s %s:\n got %s\nwant %s", testCase.agent, testCase.method, testCase.proxyPath, strings.Join(got, " "), testCase.want)
		}
	}

	// A git rule that grants fetching only.
	fetchOnly := mustParse(test, `services:
  - name: forge
    agents: [personal]
    target: https://git.example.com:443
    inject: []
    git: {repos: [org/*], fetch: true}
`)
	if findings := fetchOnly.Explain(makeRequest("personal", "POST", "/https/git.example.com/443/org/repo.git/git-receive-pack")); len(findings) != 1 || findings[0].Reason != FindingGitOperation {
		test.Errorf("push to a fetch rule: %v", findings)
	}

	// Rules of one host: the better path decides, the others are named.
	paths := mustParse(test, `services:
  - name: s
    agents: [personal]
    target: https://a.example.com:443
    rules:
      - {name: root, methods: [GET], paths: [/]}
      - {name: api, methods: [GET], paths: [/api/]}
      - {name: lit, methods: [GET], paths: [/api/v1/x]}
`)
	var got []string
	for _, finding := range paths.Explain(makeRequest("personal", "GET", "/https/a.example.com/443/api/v1/x")) {
		got = append(got, finding.Rule+"="+finding.Reason)
	}
	if want := "s/root=less_specific s/api=less_specific s/lit=allows"; strings.Join(got, " ") != want {
		test.Errorf("got %s, want %s", strings.Join(got, " "), want)
	}

	// A tie: the loader refuses such rules, so the second is added behind its back.
	twin := *paths.Rules[2]
	twin.ID = "s/twin"
	paths.Rules = append(paths.Rules, &twin)
	request := makeRequest("personal", "GET", "/https/a.example.com/443/api/v1/x")
	if match, deny := paths.Match(request); match != nil || deny != DenyConflict {
		test.Fatalf("two equal rules: %v %q", match, deny)
	}
	got = nil
	for _, finding := range paths.Explain(request) {
		got = append(got, finding.Rule+"="+finding.Reason)
	}
	if want := "s/root=less_specific s/api=less_specific s/lit=rule_conflict s/twin=rule_conflict"; strings.Join(got, " ") != want {
		test.Errorf("got %s, want %s", strings.Join(got, " "), want)
	}
}

// Explain and Match never disagree.
func TestExplainFollowsMatch(test *testing.T) {
	configuration := mustParse(test, sample)
	for _, agent := range []string{"personal", "work", "nobody"} {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			for _, proxyPath := range []string{
				"/https/git.example.com/443/api/v1/repos", "/https/git.example.com/443/api/v1/repos/org/x/issues", "/https/git.example.com/443/api/v1",
				"/https/git.example.com/443/", "/wss/git.example.com/443/api/v1/x", "/https/git.example.com/8443/api/v1/x", "/http/git.example.com/443/api/v1/x",
				"/https/git.example.com/443/org/repo.git/info/refs?service=git-upload-pack", "/https/git.example.com/443/org/repo.git/git-receive-pack",
				"/https/git.example.com/443/other/repo.git/git-upload-pack", "/https/a.example.com/443/x", "/https/a.b.example.com/443/x", "/https/example.com/443/x",
			} {
				request := makeRequest(agent, method, proxyPath)
				match, deny := configuration.Match(request)
				counts := map[string]int{}
				allowing := ""
				for _, finding := range configuration.Explain(request) {
					counts[finding.Reason]++
					if finding.Reason == FindingAllows {
						allowing = finding.Rule
					}
				}
				switch {
				case match != nil && (counts[FindingAllows] != 1 || allowing != match.Rule.ID):
					test.Errorf("%s %s %s: allowed by %s, findings %v", agent, method, proxyPath, match.Rule.ID, counts)
				case match == nil && counts[FindingAllows] != 0:
					test.Errorf("%s %s %s: denied (%s), but a rule allows: %v", agent, method, proxyPath, deny, counts)
				case deny == DenyShadowed && counts[FindingShadowed] == 0, deny == DenyConflict && counts[FindingConflict] < 2,
					deny == DenyNoRule && counts[FindingShadowed]+counts[FindingConflict]+counts[FindingLessSpecific] != 0:
					test.Errorf("%s %s %s: denied (%s), findings %v", agent, method, proxyPath, deny, counts)
				}
			}
		}
	}
}

func TestPathSpecificity(test *testing.T) {
	configuration := mustParse(test, `services:
  - name: s
    agents: [personal]
    target: https://a.example.com:443
    rules:
      - {name: root, methods: [GET], paths: [/]}
      - {name: api, methods: [GET], paths: [/api/]}
      - {name: wild, methods: [GET], paths: [/api/*/x]}
      - {name: lit, methods: [GET], paths: [/api/v1/x]}
      - {name: pre, methods: [GET], paths: [/api/v1/x/]}
`)
	testCases := map[string]string{
		"/https/a.example.com/443/":           "s/root",
		"/https/a.example.com/443/api/y":      "s/api",
		"/https/a.example.com/443/api/v2/x":   "s/wild",
		"/https/a.example.com/443/api/v1/x":   "s/lit",
		"/https/a.example.com/443/api/v1/x/y": "s/pre",
	}
	for proxyPath, want := range testCases {
		match, deny := configuration.Match(makeRequest("personal", "GET", proxyPath))
		if match == nil || match.Rule.ID != want {
			test.Errorf("%s: %v %s, want %s", proxyPath, match, deny, want)
		}
	}
}

func TestInheritanceAndSecrets(test *testing.T) {
	configuration := mustParse(test, sample)
	firstRule := configuration.Rules[0]
	if firstRule.ID != "gitea/api-read" || len(firstRule.Inject) != 1 || len(firstRule.Secrets) != 1 || firstRule.Secrets[0].Name() != "gitea" {
		test.Fatalf("inherit: %+v", firstRule)
	}
	wild := configuration.Rules[3]
	if wild.ID != "wild" || len(wild.Inject) != 0 || wild.UsesSecret() {
		test.Fatalf("inject: [] not respected: %+v", wild)
	}
	workRule := configuration.Rules[4]
	if workRule.Secrets[0].Name() != "work-gitea.api" {
		test.Fatalf("secrets map name: %s", workRule.Secrets[0].Name())
	}
	if !configuration.Rules[2].Git.AllowsReference("refs/heads/agent/x") || configuration.Rules[2].Git.AllowsReference("refs/heads/main") {
		test.Fatal("AllowsRef")
	}
	if len(configuration.Secrets) != 2 {
		test.Fatalf("secrets: %d", len(configuration.Secrets))
	}
}

func TestEgress(test *testing.T) {
	configuration := mustParse(test, `egress:
  default: deny
  allow: ["**.wikipedia.org", "pkg.go.dev", "example.org:8443"]
`+sample)
	testCases := []struct {
		host string
		port int
		want bool
	}{
		{"de.wikipedia.org", 443, true},
		{"wikipedia.org", 443, false},
		{"pkg.go.dev", 443, true},
		{"pkg.go.dev", 80, false},
		{"example.org", 8443, true},
		{"example.org", 443, false},
	}
	for _, testCase := range testCases {
		if got := configuration.EgressAllowed("personal", testCase.host, testCase.port); got != testCase.want {
			test.Errorf("%s:%d = %v", testCase.host, testCase.port, got)
		}
	}
	if !configuration.ServiceHost("git.example.com") || !configuration.ServiceHost("x.y.example.com") || configuration.ServiceHost("pkg.go.dev") {
		test.Fatal("ServiceHost")
	}
	allow := mustParse(test, "egress: {default: allow, deny: [\"*.bad.example\", \"port.example:8443\"]}\n"+sample)
	if allow.EgressAllowed("personal", "x.bad.example", 443) || !allow.EgressAllowed("personal", "good.example", 443) {
		test.Fatal("default allow")
	}
	// A deny entry without a port closes every port, one with a port only that.
	if allow.EgressAllowed("personal", "x.bad.example", 8443) || allow.EgressAllowed("personal", "port.example", 8443) || !allow.EgressAllowed("personal", "port.example", 443) {
		test.Fatal("ports of deny entries")
	}
}

func TestAgentSources(test *testing.T) {
	configuration := mustParse(test, sample)
	workAgent := configuration.agentsByName["work"]
	for address, want := range map[string]bool{"10.0.0.11": true, "10.0.0.12": false, "10.1.2.3": true, "::ffff:10.0.0.11": true} {
		if got := workAgent.AllowsSource(mustAddress(address)); got != want {
			test.Errorf("%s = %v", address, got)
		}
	}
	if !configuration.agentsByName["personal"].AllowsSource(mustAddress("192.0.2.1")) {
		test.Error("no sources means any")
	}
}

func TestEnvironmentSecrets(test *testing.T) {
	services := `services:
  - name: api
    agents: [personal]
    target: "https://api.example.com:443"
    secret: env:API_KEY
    inject: [{header: X-Key, value: "{secret}"}]
    methods: [GET]
    paths: [/]
  - name: multi
    agents: [personal]
    target: "https://multi.example.com:443"
    secrets: {first: env:API_KEY, second: ./env:file}
    inject: [{header: X-First, value: "{secret.first}"}, {header: X-Second, value: "{secret.second}"}]
    methods: [GET]
    paths: [/]
`
	environment := map[string]string{"API_KEY": "environment-secret-value\n", "EMPTY": "", "BROKEN": "a\nb"}
	options := fakeOptions()
	options.LookupEnvironment = func(variable string) (string, bool) {
		value, found := environment[variable]
		return value, found
	}
	configuration, loadError := Parse([]byte(header+services), "/etc/secretkeeper", options)
	if loadError != nil {
		test.Fatal(loadError)
	}
	if value := configuration.Rules[0].Secrets[0]; value.Name() != "api" || value.Reveal() != "environment-secret-value" {
		test.Fatalf("env secret: %s", value.Name())
	}
	second := configuration.Rules[1].Secrets[1]
	if second.Name() != "multi.second" || second.Reveal() != "value-of-env:file-long-enough" {
		test.Fatalf("./env: must be a file: %s", second.Name())
	}
	if strings.Join(configuration.SecretEnvironment, ",") != "API_KEY" {
		test.Fatalf("secret environment: %v", configuration.SecretEnvironment)
	}

	for reference, want := range map[string]string{
		"env:MISSING":  "environment variable is not set: MISSING",
		"env:EMPTY":    "secret is empty",
		"env:BROKEN":   "CR, LF or NUL",
		"env:":         `invalid environment variable name ""`,
		"env:1ABC":     "invalid environment variable name",
		"env:API-KEY":  "invalid environment variable name",
		"env:API_KEY ": "invalid environment variable name",
	} {
		broken := strings.Replace(services, "secret: env:API_KEY", "secret: \""+reference+"\"", 1)
		_, parseError := Parse([]byte(header+broken), "/etc/secretkeeper", options)
		if parseError == nil || !strings.Contains(parseError.Error(), want) {
			test.Errorf("%s: %v", reference, parseError)
		}
		if parseError != nil && strings.Contains(parseError.Error(), "a\nb") {
			test.Errorf("%s: error contains the value", reference)
		}
	}
}

func TestShortSecret(test *testing.T) {
	services := `services:
  - name: door
    agents: [personal]
    target: "https://door.example.com:443"
    secret: env:CODE
    inject: [{header: X-Api-Key, value: "{secret}"}]
    methods: [GET]
    paths: [/]
`
	parse := func(value, extra string) (*Config, error) {
		options := fakeOptions()
		options.LookupEnvironment = func(string) (string, bool) { return value, true }
		return Parse([]byte(header+services+extra), "/etc/secretkeeper", options)
	}
	const short = "nineteen-characters"

	_, loadError := parse(short, "")
	if loadError == nil {
		test.Fatal("a secret of 19 bytes loaded")
	}
	message := loadError.Error()
	if !strings.Contains(message, "secret door is shorter than 20 bytes") || !strings.Contains(message, "allow_short_secret: true") {
		test.Errorf("error does not explain itself: %s", message)
	}
	if strings.Contains(message, short) {
		test.Errorf("error contains the value: %s", message)
	}
	// One problem, not a second one about a secret the inject cannot find.
	if strings.Contains(message, "{secret}") || strings.Count(message, "\n") > 1 {
		test.Errorf("follow-up errors: %s", message)
	}

	accepted, loadError := parse(short, "    allow_short_secret: true\n")
	if loadError != nil {
		test.Fatalf("allow_short_secret: %v", loadError)
	}
	warnings := strings.Join(accepted.Warnings, "\n")
	if !strings.Contains(warnings, "secret door is shorter than 20 bytes (allow_short_secret)") || strings.Contains(warnings, short) {
		test.Errorf("warnings: %s", warnings)
	}
	if accepted.Rules[0].Secrets[0].Reveal() != short {
		test.Error("the accepted secret is not the one of the rule")
	}

	exact, loadError := parse("twenty-characters-ok", "")
	if loadError != nil {
		test.Fatalf("a secret of 20 bytes: %v", loadError)
	}
	if strings.Contains(strings.Join(exact.Warnings, "\n"), "shorter") {
		test.Errorf("warning for a secret of 20 bytes: %v", exact.Warnings)
	}

	// The setting belongs to the service, where the secrets are.
	if _, loadError = parse("twenty-characters-ok", "    allow_short_secret: maybe\n"); loadError == nil {
		test.Error("allow_short_secret: maybe loaded")
	}
	rules := strings.Replace(services, "    methods: [GET]\n    paths: [/]\n", "    rules:\n      - {name: read, methods: [GET], paths: [/], allow_short_secret: true}\n", 1)
	if _, loadError = Parse([]byte(header+rules), "/etc/secretkeeper", fakeOptions()); loadError == nil || !strings.Contains(loadError.Error(), "allow_short_secret") {
		test.Errorf("allow_short_secret on a rule: %v", loadError)
	}
}

func TestHostShadowing(test *testing.T) {
	configuration := mustParse(test, `services:
  - name: api                     # api.example.org: read only, own token
    agents: [personal, work]
    target: https://api.example.org:443
    secret: /run/secrets/api_readonly
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/v1/]
  - name: rest                    # every other subdomain: broad token
    agents: [personal]
    target: "https://**.example.org:443"
    secret: /run/secrets/wide
    broad_secret: true
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET, POST, DELETE]
    paths: [/]
  - name: one-level               # one label: more specific than "**"
    agents: [personal]
    target: "https://*.example.org:443"
    inject: []
    methods: [GET]
    paths: [/static/]
  - name: deeper                  # longer fixed part: more specific than "**.example.org"
    agents: [personal]
    target: "https://**.eu.example.org:443"
    inject: []
    methods: [GET]
    paths: [/]
  - name: work-wide               # another agent's wildcard
    agents: [work]
    target: "https://**.example.org:443"
    inject: []
    methods: [GET, POST]
    paths: [/]
`)
	testCases := []struct {
		agent, method, proxyPath string
		rule, deny               string
	}{
		{"personal", "GET", "/https/api.example.org/443/v1/x", "api", ""},
		// the exact host's rules decide alone: no fall back to "**"
		{"personal", "DELETE", "/https/api.example.org/443/v1/x", "", DenyShadowed},
		{"personal", "POST", "/https/api.example.org/443/admin", "", DenyShadowed},
		// the rules are per port: on 8443 there is none at all
		{"personal", "DELETE", "/https/api.example.org/8443/v1/x", "", DenyNoRule},
		// "*" shadows "**" for one level only
		{"personal", "GET", "/https/www.example.org/443/static/a", "one-level", ""},
		{"personal", "POST", "/https/www.example.org/443/form", "", DenyShadowed},
		{"personal", "POST", "/https/a.b.example.org/443/form", "rest", ""},
		// the longer fixed part shadows the shorter one
		{"personal", "GET", "/https/x.eu.example.org/443/", "deeper", ""},
		{"personal", "POST", "/https/x.eu.example.org/443/", "", DenyShadowed},
		// not a subdomain at all: no rule
		{"personal", "GET", "/https/example.org/443/", "", DenyNoRule},
		// work also has the exact rule, so it shadows work's wildcard too
		{"work", "GET", "/https/api.example.org/443/v1/x", "api", ""},
		{"work", "POST", "/https/api.example.org/443/v1/x", "", DenyShadowed},
		{"work", "POST", "/https/b.example.org/443/x", "work-wide", ""},
	}
	for _, testCase := range testCases {
		match, deny := configuration.Match(makeRequest(testCase.agent, testCase.method, testCase.proxyPath))
		got := ""
		if match != nil {
			got = match.Rule.ID
		}
		if got != testCase.rule || deny != testCase.deny {
			test.Errorf("%s %s %s = %q %q, want %q %q", testCase.agent, testCase.method, testCase.proxyPath, got, deny, testCase.rule, testCase.deny)
		}
	}

	warnings := strings.Join(configuration.Warnings, "\n")
	for _, want := range []string{
		"https://api.example.org:443 has rules of its own (api), so rule rest (**.example.org) does not apply there",
		"https://api.example.org:443 has rules of its own (api), so rule work-wide (**.example.org) does not apply there",
		"https://*.example.org:443 has rules of its own (one-level), so rule rest (**.example.org) does not apply there",
		"https://**.eu.example.org:443 has rules of its own (deeper), so rule rest (**.example.org) does not apply there",
	} {
		if !strings.Contains(warnings, want) {
			test.Errorf("missing warning %q in:\n%s", want, warnings)
		}
	}
	// a rule of one agent never shadows another agent's rule
	if strings.Contains(warnings, "(one-level), so rule work-wide") {
		test.Errorf("cross-agent shadow warning:\n%s", warnings)
	}
}

func TestEgressDefaults(test *testing.T) {
	// Without an egress block every CONNECT is refused.
	none := mustParse(test, sample)
	if none.EgressAllowed("personal", "docs.python.org", 443) || none.EgressAllowed("personal", "example.org", 443) {
		test.Error("CONNECT allowed without an egress block")
	}
	// An egress block without default denies everything not listed.
	implicit := mustParse(test, "egress: {allow: [docs.python.org]}\n"+sample)
	if !implicit.EgressAllowed("personal", "docs.python.org", 443) || implicit.EgressAllowed("personal", "example.org", 443) {
		test.Error("default is not deny")
	}
	for _, configuration := range []*Config{none, implicit} {
		if slices.ContainsFunc(configuration.Warnings, func(warning string) bool { return strings.HasPrefix(warning, "egress.default") }) {
			test.Errorf("warning without default: allow: %v", configuration.Warnings)
		}
	}
	// default: allow works, but warns.
	open := mustParse(test, "egress: {default: allow}\n"+sample)
	if !open.EgressAllowed("personal", "example.org", 443) {
		test.Error("default: allow not applied")
	}
	if !slices.ContainsFunc(open.Warnings, func(warning string) bool {
		return strings.HasPrefix(warning, "egress.default: allow lets the agent open TLS tunnels")
	}) {
		test.Errorf("no warning for default: allow: %v", open.Warnings)
	}
}

// The commented-out egress block of the example is valid once uncommented.
func TestExampleEgressBlock(test *testing.T) {
	data := exampleDocument(test)
	var block []string
	for _, line := range strings.Split(data, "\n") {
		if strings.HasPrefix(line, "#egress:") || (len(block) > 0 && strings.HasPrefix(line, "#  ")) {
			block = append(block, strings.TrimPrefix(line, "#"))
		} else if len(block) > 0 {
			break
		}
	}
	if len(block) < 3 {
		test.Fatalf("commented egress block not found: %v", block)
	}
	// With the example's services: no host of the block may have a service rule.
	document := strings.Replace(data, "#egress:\n", strings.Join(block, "\n")+"\n#replaced:\n", 1)
	configuration, loadError := Parse([]byte(document), ".", fakeOptions())
	if loadError != nil {
		test.Fatal(loadError)
	}
	for _, host := range []string{"registry.npmjs.org", "files.pythonhosted.org", "proxy.golang.org", "static.crates.io", "repo.maven.apache.org", "rubygems.org", "repo.packagist.org", "api.nuget.org"} {
		if !configuration.EgressAllowed("personal", host, 443) || configuration.ServiceHost(host) {
			test.Errorf("%s: not usable through CONNECT", host)
		}
	}
	if configuration.EgressAllowed("personal", "example.org", 443) {
		test.Error("example egress block allows unlisted hosts")
	}
	for _, warning := range configuration.Warnings {
		if strings.HasPrefix(warning, "egress.") {
			test.Errorf("example egress block warns: %s", warning)
		}
	}
}

func TestEgressServiceHostWarning(test *testing.T) {
	configuration := mustParse(test, `egress:
  allow: [git.example.com, "**.example.com", pkg.go.dev]
`+sample)
	warnings := strings.Join(configuration.Warnings, "\n")
	for _, want := range []string{
		"egress.allow: git.example.com: overlaps git.example.com of rule gitea/api-read",
		"egress.allow: **.example.com: overlaps git.example.com of rule gitea/api-read",
	} {
		if !strings.Contains(warnings, want) {
			test.Errorf("missing %q in:\n%s", want, warnings)
		}
	}
	if strings.Contains(warnings, "pkg.go.dev: overlaps") {
		test.Errorf("warning for a host without service rule:\n%s", warnings)
	}
}

// Only the four schemes and canonical ports 1-65535.
func TestSchemeAndPortValidation(test *testing.T) {
	service := func(targetURL string) string {
		return header + "services:\n  - name: a\n    agents: [personal]\n    target: \"" + targetURL + "\"\n    methods: [GET]\n    paths: [/]\n"
	}
	for _, targetURL := range []string{
		"ftp://a.example.com:21",
		"file://a.example.com:1",
		"gopher://a.example.com:70",
		"HTTPS://a.example.com:443",
		"https//a.example.com:443",
		"https://a.example.com:0",
		"https://a.example.com:65536",
		"https://a.example.com:0443",
		"https://a.example.com:+443",
		"https://a.example.com:-1",
		"https://a.example.com:443x",
		"https://a.example.com:",
		"https://a.example.com",
		"https://user@a.example.com:443",
		"https://a.example.com:443/path",
		"https://a.example.com:443?query",
		"https://:443",
	} {
		parseErrorText(test, service(targetURL))
	}
	for _, targetURL := range []string{"https://a.example.com:443", "http://a.example.com:80", "wss://a.example.com:1", "ws://a.example.com:65535"} {
		// A wss or ws target needs websocket: true; the others may have it.
		mustParse(test, strings.TrimPrefix(service(targetURL), header)+"    websocket: true\n")
	}

	for _, pattern := range []string{
		"a.example.com:0",
		"a.example.com:65536",
		"a.example.com:0443",
		"a.example.com:+443",
		"a.example.com:abc",
		"a.example.com:",
		"https://a.example.com",
		"a.example.com/path",
	} {
		parseErrorText(test, header+"egress:\n  allow: [\""+pattern+"\"]\n"+sample)
	}
	configuration := mustParse(test, "egress:\n  allow: [\"a.example.com:1\", \"b.example.com:65535\"]\n"+sample)
	if !configuration.EgressAllowed("personal", "a.example.com", 1) || !configuration.EgressAllowed("personal", "b.example.com", 65535) || configuration.EgressAllowed("personal", "a.example.com", 443) {
		test.Fatal("explicit egress ports")
	}
}

func TestMetricsToken(test *testing.T) {
	const metricsHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	configuration := mustParse(test, "listen: {health: \"127.0.0.1:9090\", metrics_token_sha256: \""+metricsHash+"\"}\n"+sample)
	if !configuration.Listen.HasMetricsTokenHash || configuration.Listen.MetricsTokenHash[0] != 0x01 || configuration.Listen.MetricsTokenHash[31] != 0xef {
		test.Fatalf("metrics token hash: %+v", configuration.Listen)
	}
	if mustParse(test, sample).Listen.HasMetricsTokenHash {
		test.Fatal("metrics token without configuration")
	}
}

func TestUnsafeConfigurations(test *testing.T) {
	service := func(body string) string {
		return header + "services:\n  - name: a\n    agents: [personal]\n    target: https://a.example.com:443\n" + body
	}
	testCases := []struct{ document, want string }{
		{service("    methods: [TRACE]\n    paths: [/]\n"), "TRACE is never forwarded"},
		{service("    methods: [GET, TRACK]\n    paths: [/]\n"), "TRACK is never forwarded"},
		{service("    secret: /run/secrets/a\n    inject: [{header: X-Api-Key, value: \"{secret}\"}]\n    rules:\n      - name: public\n        inject:\n        methods: [GET]\n        paths: [/]\n"), "\"inject\" has no value"},
		{header + "services:\n  - name: gitea.api\n    agents: [personal]\n    target: https://a.example.com:443\n    secret: /run/secrets/x\n    inject: [{header: X-Api-Key, value: \"{secret}\"}]\n    methods: [GET]\n    paths: [/a/]\n" +
			"  - name: gitea\n    agents: [personal]\n    target: https://b.example.com:443\n    secrets: {api: /run/secrets/y}\n    inject: [{header: X-Api-Key, value: \"{secret.api}\"}]\n    methods: [GET]\n    paths: [/b/]\n", "secret name gitea.api is used twice"},
	}
	for _, testCase := range testCases {
		if got := parseErrorText(test, testCase.document); !strings.Contains(got, testCase.want) {
			test.Errorf("error does not contain %q:\n%s", testCase.want, got)
		}
	}
}

func TestPathWildcards(test *testing.T) {
	configuration := mustParse(test, `services:
  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: []
    rules:
      - name: items
        methods: [GET]
        paths: [/items/*, "/star/%2A"]
      - name: gitlab
        allow_encoded_slash: true
        methods: [GET]
        paths: [/projects/*/issues]
`)
	testCases := []struct {
		segments []string
		want     string // rule ID, "" for no match
	}{
		{[]string{"items", "x"}, "a/items"},
		{[]string{"items", "a/b"}, ""},
		{[]string{"items", "a\\b"}, ""},
		{[]string{"items", ""}, ""},
		{[]string{"star", "*"}, "a/items"},
		{[]string{"star", "x"}, ""},
		{[]string{"projects", "group/project", "issues"}, "a/gitlab"},
		{[]string{"projects", "x", "issues"}, "a/gitlab"},
	}
	for _, testCase := range testCases {
		requestTarget := target.Target{Scheme: "https", Host: "a.example.com", Port: 443, Segments: testCase.segments, Path: "/" + strings.Join(testCase.segments, "/")}
		match, _ := configuration.Match(Request{Agent: "personal", Method: "GET", Target: requestTarget})
		got := ""
		if match != nil {
			got = match.Rule.ID
		}
		if got != testCase.want {
			test.Errorf("%q = %q, want %q", testCase.segments, got, testCase.want)
		}
	}
}

// Rules that would tie are a load error, however their patterns are written.
func TestConflictsBetweenPatterns(test *testing.T) {
	twoRules := func(first, second string) string {
		return header + "services:\n  - name: a\n    agents: [personal]\n    target: https://a.example.com:443\n    inject: []\n    rules:\n" +
			"      - {name: one, " + first + "}\n      - {name: two, " + second + "}\n"
	}
	conflicts := []struct{ first, second string }{
		{"methods: [GET], paths: [/repos/*/issues]", "methods: [GET], paths: [/repos/acme/*]"},
		{"methods: [GET], paths: [/a%62]", "methods: [GET], paths: [/ab]"},
		{"methods: [GET], paths: [/x/*]", "methods: [\"*\"], paths: [/y/*, /x/*]"},
		{"git: {repos: [org/*], fetch: true}", "git: {repos: [\"*/repo\"], fetch: true}"},
	}
	for _, testCase := range conflicts {
		if got := parseErrorText(test, twoRules(testCase.first, testCase.second)); !strings.Contains(got, "overlap equally specific") {
			test.Errorf("%s / %s: %s", testCase.first, testCase.second, got)
		}
	}
	fine := []struct{ first, second string }{
		{"methods: [GET], paths: [/repos/*/issues]", "methods: [GET], paths: [/repos/acme/pulls]"},
		{"methods: [GET], paths: [/repos/*/issues]", "methods: [POST], paths: [/repos/acme/*]"},
		{"methods: [GET], paths: [/items/*]", "methods: [GET], paths: [/items/a%2Fb]"},
		{"methods: [GET], paths: [/a/]", "methods: [GET], paths: [/a]"},
		{"git: {repos: [org/*], fetch: true}", "git: {repos: [org/repo], fetch: true}"},
	}
	for _, testCase := range fine {
		mustParse(test, strings.TrimPrefix(twoRules(testCase.first, testCase.second), header))
	}
}

func TestForwardCredentials(test *testing.T) {
	configuration := mustParse(test, `services:
  - name: api
    agents: [personal]
    target: https://api.example.com:443
    secret: /run/secrets/api
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    forward_credentials: [cookie, "?Key"]
    rules:
      - name: inherited
        methods: [GET]
        paths: [/a/]
      - name: own
        forward_credentials: [X-Session-Token, Set-Cookie, "?page_token"]
        methods: [GET]
        paths: [/b/]
      - name: none
        forward_credentials: []
        methods: [GET]
        paths: [/c/]
`)
	inherited, own, none := configuration.Rules[0].ForwardCredentials, configuration.Rules[1].ForwardCredentials, configuration.Rules[2].ForwardCredentials
	if !slices.Equal(inherited.Headers, []string{"Cookie"}) || !slices.Equal(inherited.Query, []string{"key"}) || inherited.SetCookie {
		test.Errorf("inherited: %+v", inherited)
	}
	if !slices.Equal(own.Headers, []string{"X-Session-Token"}) || !slices.Equal(own.Query, []string{"page_token"}) || !own.SetCookie {
		test.Errorf("own: %+v", own)
	}
	if len(none.Headers)+len(none.Query) != 0 || none.SetCookie {
		test.Errorf("empty list: %+v", none)
	}

	service := func(list string) string {
		return header + "services:\n  - name: a\n    agents: [personal]\n    target: https://a.example.com:443\n    methods: [GET]\n    paths: [/]\n    forward_credentials: " + list + "\n"
	}
	for list, want := range map[string]string{
		`["not a header"]`:         "not a header name",
		`["?"]`:                    "invalid query parameter name",
		`["?a=b"]`:                 "invalid query parameter name",
		`[Cookie, cookie]`:         "listed twice",
		`["?key", "?KEY"]`:         "listed twice",
		`[Set-Cookie, set-cookie]`: "listed twice",
		`[Proxy-Authorization]`:    "never forwarded",
	} {
		if got := parseErrorText(test, service(list)); !strings.Contains(got, want) {
			test.Errorf("%s: error does not contain %q:\n%s", list, want, got)
		}
	}
}

// websocket is inherited; a ws target must not sit on a rule without it.
func TestWebSocketField(test *testing.T) {
	configuration := mustParse(test, `services:
  - name: plain
    agents: [personal]
    target: https://plain.example.com:443
    methods: [GET]
    paths: [/]
  - name: stream
    agents: [personal]
    target: https://stream.example.com:443
    websocket: true
    rules:
      - name: inherited
        methods: [GET]
        paths: [/a/]
      - name: "off"
        websocket: false
        methods: [GET]
        paths: [/b/]
  - name: api
    agents: [personal]
    target: https://api.example.com:443
    rules:
      - name: socket
        websocket: true
        methods: [GET]
        paths: [/socket]
      - name: rest
        methods: [GET]
        paths: [/v1/]
  - name: socket-target
    agents: [personal]
    target: wss://socket.example.com:443
    websocket: true
    rules:
      - name: socket
        methods: [GET]
        paths: [/socket]
      - name: rest                   # its own target, so it may refuse them
        target: https://socket.example.com:443
        websocket: false
        methods: [GET]
        paths: [/v1/]
`)
	want := map[string]bool{
		"plain": false, "stream/inherited": true, "stream/off": false, "api/socket": true, "api/rest": false,
		"socket-target/socket": true, "socket-target/rest": false,
	}
	if len(configuration.Rules) != len(want) {
		test.Fatalf("%d rules, want %d", len(configuration.Rules), len(want))
	}
	for _, rule := range configuration.Rules {
		if allowed, known := want[rule.ID]; !known || rule.WebSocket != allowed {
			test.Errorf("%s: WebSocket = %v", rule.ID, rule.WebSocket)
		}
	}

	service := func(body string) string {
		return header + "services:\n  - name: a\n    agents: [personal]\n" + body
	}
	simple := "    methods: [GET]\n    paths: [/]\n"
	for name, testCase := range map[string]struct{ document, want string }{
		"wss target": {
			service("    target: wss://a.example.com:443\n" + simple),
			`services[0] (a): target "wss://a.example.com:443": a wss or ws target needs websocket: true`,
		},
		"ws target": {
			service("    target: ws://a.example.com:80\n" + simple),
			`target "ws://a.example.com:80": a wss or ws target needs websocket: true`,
		},
		"switched off": {
			service("    target: wss://a.example.com:443\n    websocket: false\n" + simple),
			"needs websocket: true",
		},
		"one of several targets": {
			service("    targets: [\"https://a.example.com:443\", \"wss://b.example.com:443\"]\n" + simple),
			`target "wss://b.example.com:443": a wss or ws target needs websocket: true`,
		},
		"a rule that switches the inherited field off": {
			service("    target: wss://a.example.com:443\n    websocket: true\n    rules:\n      - name: r\n        websocket: false\n        methods: [GET]\n        paths: [/]\n"),
			`rules[0] (r): target "wss://a.example.com:443": a wss or ws target needs websocket: true`,
		},
		"not a boolean": {
			service("    target: https://a.example.com:443\n    websocket: sometimes\n" + simple),
			"into bool",
		},
	} {
		if got := parseErrorText(test, testCase.document); !strings.Contains(got, testCase.want) {
			test.Errorf("%s: error does not contain %q:\n%s", name, testCase.want, got)
		}
	}
}

func TestPushOptions(test *testing.T) {
	git := func(body string) string {
		return "services:\n  - name: forge\n    agents: [personal]\n    target: https://git.example.com:443\n    git:\n      repos: [org/*]\n" + body
	}
	configuration := mustParse(test, git("      push_refs: [refs/heads/agent/*]\n      push_options: [ci.skip, \"topic=*\"]\n"))
	rule := configuration.Rules[0].Git
	for option, want := range map[string]bool{
		"ci.skip": true, "topic=x": true, "topic=": true, "topic=a/b c": true,
		"ci.skip=1": false, "ci": false, "topic": false, "merge_request.create": false, "": false, "xtopic=1": false,
	} {
		if got := rule.AllowsPushOption(option); got != want {
			test.Errorf("AllowsPushOption(%q) = %v", option, got)
		}
	}
	if withoutList := mustParse(test, git("      push_refs: [refs/heads/agent/*]\n")).Rules[0].Git; withoutList.AllowsPushOption("ci.skip") {
		test.Error("option allowed without push_options")
	}
	for body, want := range map[string]string{
		"      push_refs: [refs/heads/x]\n      push_options: [\"\"]\n":             "empty or with control characters",
		"      push_refs: [refs/heads/x]\n      push_options: [\"a*b\"]\n":          "only at the end",
		"      push_refs: [refs/heads/x]\n      push_options: [\"**\"]\n":           "only at the end",
		"      push_refs: [refs/heads/x]\n      push_options: [ci.skip, ci.skip]\n": "listed twice",
		"      fetch: true\n      push_options: [ci.skip]\n":                        "without push_refs",
	} {
		if got := parseErrorText(test, header+git(body)); !strings.Contains(got, want) {
			test.Errorf("error does not contain %q:\n%s", want, got)
		}
	}
}

// What one agent needs through CONNECT is not open to every other agent.
func TestEgressPerAgent(test *testing.T) {
	configuration := mustParse(test, `egress:
  allow: [pkg.go.dev]
  agents:
    personal:
      allow: [registry.npmjs.org, "example.org:8443"]
    work:
      allow: [repo.maven.apache.org]
`+sample)
	for _, testCase := range []struct {
		agent, host string
		port        int
		want        bool
	}{
		{"personal", "pkg.go.dev", 443, true},
		{"work", "pkg.go.dev", 443, true},
		{"personal", "registry.npmjs.org", 443, true},
		{"work", "registry.npmjs.org", 443, false},
		{"personal", "example.org", 8443, true},
		{"personal", "example.org", 443, false},
		{"work", "repo.maven.apache.org", 443, true},
		{"personal", "repo.maven.apache.org", 443, false},
		{"unknown", "registry.npmjs.org", 443, false},
		{"", "pkg.go.dev", 443, true},
	} {
		if got := configuration.EgressAllowed(testCase.agent, testCase.host, testCase.port); got != testCase.want {
			test.Errorf("%s to %s:%d = %v", testCase.agent, testCase.host, testCase.port, got)
		}
	}

	// With default: allow, an agent's deny list adds to the shared one.
	open := mustParse(test, "egress: {default: allow, deny: [bad.example], agents: {work: {deny: [\"*.internal.example\"]}}}\n"+sample)
	if open.EgressAllowed("work", "x.internal.example", 443) || open.EgressAllowed("work", "x.internal.example", 8443) || !open.EgressAllowed("personal", "x.internal.example", 443) ||
		open.EgressAllowed("personal", "bad.example", 443) || !open.EgressAllowed("work", "good.example", 443) {
		test.Error("deny lists with default: allow")
	}

	warnings := strings.Join(mustParse(test, "egress: {agents: {work: {allow: [git.example.com], deny: [x.example]}}}\n"+sample).Warnings, "\n")
	for _, want := range []string{"egress.agents.work.allow: git.example.com: overlaps git.example.com of rule", "egress.agents.work.deny: has no effect with default: deny"} {
		if !strings.Contains(warnings, want) {
			test.Errorf("missing %q in:\n%s", want, warnings)
		}
	}
	if warnings = strings.Join(mustParse(test, "egress: {default: allow, agents: {work: {allow: [x.example]}}}\n"+sample).Warnings, "\n"); !strings.Contains(warnings, "egress.agents.work.allow: has no effect with default: allow") {
		test.Errorf("allow list with default: allow: %s", warnings)
	}
	for document, want := range map[string]string{
		"egress: {agents: {nobody: {allow: [x.example]}}}\n": "egress.agents.nobody: unknown agent",
		"egress: {agents: {work: {}}}\n":                     "egress.agents.work: needs allow or deny",
		"egress: {agents: {work: {allow: [\"*.com\"]}}}\n":   "egress.agents.work.allow",
	} {
		if got := parseErrorText(test, header+document+sample); !strings.Contains(got, want) {
			test.Errorf("error does not contain %q:\n%s", want, got)
		}
	}
}

func TestListenLimits(test *testing.T) {
	defaults := mustParse(test, sample).Listen
	if defaults.MaxConnections != 1024 || defaults.MaxConnectionsPerSource != 256 || defaults.Shutdown != 10*time.Second {
		test.Errorf("defaults: %+v", defaults)
	}
	if defaults.ResponseIdle != 15*time.Minute || defaults.TunnelIdle != 5*time.Minute {
		test.Errorf("default idle times: %+v", defaults)
	}
	parse := func(listen string) (*Config, error) {
		return Parse([]byte("listen: "+listen+"\n"+header+sample), "/etc/secretkeeper", fakeOptions())
	}
	configuration, loadError := parse("{max_connections: 4000, shutdown_seconds: 300}")
	if loadError != nil {
		test.Fatal(loadError)
	}
	if listen := configuration.Listen; listen.MaxConnections != 4000 || listen.MaxConnectionsPerSource != 1000 || listen.Shutdown != 5*time.Minute {
		test.Errorf("a quarter of the connections per source: %+v", listen)
	}
	if configuration, loadError = parse("{max_connections: 2, max_connections_per_source: 2, shutdown_seconds: 0}"); loadError != nil {
		test.Fatal(loadError)
	}
	if listen := configuration.Listen; listen.MaxConnections != 2 || listen.MaxConnectionsPerSource != 2 || listen.Shutdown != 0 {
		test.Errorf("explicit values: %+v", listen)
	}
	// 64 open requests per agent do not fit into 2 connections per source: one warning.
	warnings := strings.Join(configuration.Warnings, "\n")
	if !strings.Contains(warnings, "listen.max_connections_per_source: 2 is below max_concurrent_requests of 2 agents (highest 64)") {
		test.Errorf("warnings: %s", warnings)
	}
	if configuration, loadError = parse("{max_connections: 3}"); loadError != nil || configuration.Listen.MaxConnectionsPerSource != 1 {
		test.Errorf("at least one connection per source: %v %v", configuration, loadError)
	}
	if strings.Contains(strings.Join(mustParse(test, sample).Warnings, "\n"), "max_connections_per_source") {
		test.Error("warning with the defaults")
	}
	if configuration, loadError = parse("{response_idle_seconds: 1800, tunnel_idle_seconds: 1}"); loadError != nil {
		test.Fatal(loadError)
	}
	if listen := configuration.Listen; listen.ResponseIdle != 30*time.Minute || listen.TunnelIdle != time.Second {
		test.Errorf("idle times: %+v", listen)
	}

	for listen, want := range map[string]string{
		"{max_connections: 0}":                                  "listen.max_connections: must be between 1 and 1000000",
		"{max_connections: 1000001}":                            "listen.max_connections: must be between 1 and 1000000",
		"{max_connections_per_source: 0}":                       "listen.max_connections_per_source: must be between 1 and max_connections (1024)",
		"{max_connections: 10, max_connections_per_source: 11}": "listen.max_connections_per_source: must be between 1 and max_connections (10)",
		"{shutdown_seconds: -1}":                                "listen.shutdown_seconds: must be between 0 and 3600",
		"{shutdown_seconds: 3601}":                              "listen.shutdown_seconds: must be between 0 and 3600",
		"{shutdown_seconds: 10s}":                               "cannot construct",
		"{response_idle_seconds: 0}":                            "listen.response_idle_seconds: must be between 1 and 86400",
		"{response_idle_seconds: 86401}":                        "listen.response_idle_seconds: must be between 1 and 86400",
		"{tunnel_idle_seconds: 0}":                              "listen.tunnel_idle_seconds: must be between 1 and 86400",
		"{tunnel_idle_seconds: -5}":                             "listen.tunnel_idle_seconds: must be between 1 and 86400",
		"{tunnel_idle_seconds: 5m}":                             "cannot construct",
		"{max_connections: many}":                               "cannot construct",
	} {
		if _, parseError := parse(listen); parseError == nil || !strings.Contains(parseError.Error(), want) {
			test.Errorf("%s: %v", listen, parseError)
		}
	}
}

// Whatever a broader rule still allows on the paths of a narrower one is warned
// about, unless the narrower rule grants it itself.
func TestNarrowerRuleWarnings(test *testing.T) {
	configuration := mustParse(test, `services:
  - name: api
    agents: [personal]
    target: https://api.example.org:443
    secret: /run/secrets/api
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    rules:
      - {name: all, methods: [GET, POST, DELETE], paths: [/api/, "/repos/*/issues"]}
      - {name: admin, methods: [GET], paths: [/api/admin/]}          # meant as "read only below admin"
      - {name: issues, methods: [GET], paths: [/repos/acme/issues]}  # the same with a wildcard above it
      - {name: upload, methods: [PUT], paths: [/api/files/]}         # adds a method; the others still pass
      - {name: half, methods: [GET], paths: [/api/half/]}            # GET here and POST in the next rule:
      - {name: other-half, methods: [POST], paths: [/api/half/]}     # DELETE is still left to "all"
      - {name: whole, methods: [GET, POST, DELETE], paths: [/api/whole/]}
  - name: open
    agents: [personal]
    target: https://open.example.org:443
    inject: []
    rules:
      - {name: everything, methods: ["*"], paths: [/]}
      - {name: status, methods: [GET], paths: [/status]}
  - name: forge
    agents: [personal]
    target: https://git.example.org:443
    secret: /run/secrets/forge
    inject: [{basic: {user: agent, password: "{secret}"}}]
    rules:
      - {name: all, git: {repos: ["org/*"], fetch: true, push_refs: ["refs/heads/*"]}}
      - {name: protected, git: {repos: [org/protected], fetch: true}}                      # meant as "no push here"
      - {name: narrow-refs, git: {repos: [org/tools], fetch: true, push_refs: ["refs/heads/agent/*"]}}
  - name: mirror
    agents: [personal]
    target: https://mirror.example.org:443
    inject: []
    rules:
      - {name: read, git: {repos: ["org/*"], fetch: true}}
      - {name: write, git: {repos: [org/sandbox], push_refs: ["refs/heads/*"]}}             # adds push; fetch still passes
      - {name: both, git: {repos: [org/playground], fetch: true, push_refs: ["refs/heads/*"]}}
  - name: other-agent                 # work's rule does not concern personal's
    agents: [work]
    target: https://api.example.org:443
    inject: []
    methods: [GET]
    paths: [/api/admin/users]
`)
	warnings := strings.Join(configuration.Warnings, "\n")
	for _, want := range []string{
		"rules: api/admin (/api/admin/) grants GET, yet api/all (/api/) still allows DELETE, POST there: on one host a narrower rule adds to a broader one, it does not restrict it",
		"rules: api/issues (/repos/acme/issues) grants GET, yet api/all (/repos/*/issues) still allows DELETE, POST there",
		"rules: api/half (/api/half/) grants GET, yet api/all (/api/) still allows DELETE there",
		"rules: open/status (/status) grants GET, yet open/everything (/) still allows every other method there",
		"rules: forge/protected (git repos org/protected) grants fetch, yet forge/all (org/*) still allows push there",
		// A narrower rule that adds something still leaves the rest to the broader one.
		"rules: api/upload (/api/files/) grants PUT, yet api/all (/api/) still allows DELETE, GET, POST there",
		"rules: mirror/write (git repos org/sandbox) grants push, yet mirror/read (org/*) still allows fetch there: on one host a narrower rule adds to a broader one, " +
			"it does not restrict it; if that is meant, grant it in the narrower rule too",
	} {
		if !strings.Contains(warnings, want) {
			test.Errorf("missing warning %q in:\n%s", want, warnings)
		}
	}
	if count := strings.Count(warnings, "it does not restrict it"); count != 7 {
		test.Errorf("%d warnings of this kind, want 7:\n%s", count, warnings)
	}
	// Silent: rules that grant everything the broader one allows, and other agents.
	for _, unwanted := range []string{"api/whole", "api/other-half", "forge/narrow-refs", "mirror/both", "other-agent"} {
		if strings.Contains(warnings, unwanted) {
			test.Errorf("warning about %s:\n%s", unwanted, warnings)
		}
	}

	// What the warnings say is what Match does.
	for _, testCase := range []struct{ method, proxyPath, rule string }{
		{"GET", "/https/api.example.org/443/api/admin/users", "api/admin"},
		{"POST", "/https/api.example.org/443/api/admin/users", "api/all"},
		{"DELETE", "/https/api.example.org/443/repos/acme/issues", "api/all"},
		{"DELETE", "/https/api.example.org/443/api/half/x", "api/all"},
		{"POST", "/https/open.example.org/443/status", "open/everything"},
		{"GET", "/https/git.example.org/443/org/protected.git/info/refs?service=git-upload-pack", "forge/protected"},
		{"GET", "/https/git.example.org/443/org/protected.git/info/refs?service=git-receive-pack", "forge/all"},
		{"POST", "/https/git.example.org/443/org/protected.git/git-receive-pack", "forge/all"},
		// A rule that has the operation itself decides: its refs apply.
		{"POST", "/https/git.example.org/443/org/tools.git/git-receive-pack", "forge/narrow-refs"},
	} {
		match, deny := configuration.Match(makeRequest("personal", testCase.method, testCase.proxyPath))
		if match == nil || match.Rule.ID != testCase.rule {
			test.Errorf("%s %s: %v %q, want %s", testCase.method, testCase.proxyPath, match, deny, testCase.rule)
		}
	}
}

func TestPatternCovers(test *testing.T) {
	parse := func(text string, encodedSlash bool) PathPattern {
		pattern, parseError := parsePathPattern(text)
		if parseError != nil {
			test.Fatalf("%s: %v", text, parseError)
		}
		pattern.EncodedSlash = encodedSlash
		return pattern
	}
	for _, testCase := range []struct {
		broad, narrow string
		want          bool
	}{
		{"/", "/a", true},
		{"/", "/a/", true},
		{"/", "/", true},
		{"/a/", "/a/b", true},
		{"/a/", "/a/b/", true},
		{"/a/", "/a/*/c", true},
		{"/a/", "/a", false}, // a prefix does not match its own path
		{"/a/", "/b/c", false},
		{"/a/b/", "/a/", false},
		{"/a/*", "/a/b", true},
		{"/a/*", "/a/*", true},
		{"/a/b", "/a/*", false},
		{"/a/*", "/a/b/c", false},
		{"/a/*", "/a/b/", false},
		{"/a/*/c", "/a/b/c", true},
		{"/a/*/c", "/a/b/d", false},
		{"/a/*/", "/a/b/c", true},
		{"/a/*", "/a/b%2Fc", false}, // "*" does not take an encoded slash
		{"/a/%2A", "/a/*", false},   // a literal asterisk is not a wildcard
	} {
		if got := parse(testCase.broad, false).covers(parse(testCase.narrow, false)); got != testCase.want {
			test.Errorf("%s covers %s = %v, want %v", testCase.broad, testCase.narrow, got, testCase.want)
		}
	}
	if !parse("/a/*", true).covers(parse("/a/b%2Fc", false)) {
		test.Error("with allow_encoded_slash, * takes a segment with an encoded slash")
	}
	if parse("/a/*", false).covers(parse("/a/*", true)) {
		test.Error("a wildcard that takes encoded slashes matches more than one that does not")
	}
}

func TestAgentsWithoutSources(test *testing.T) {
	warnings := strings.Join(mustParse(test, sample).Warnings, "\n")
	if !strings.Contains(warnings, "agents: without sources, the token works from any address: personal; set sources to the address of the agent") {
		test.Errorf("warnings: %s", warnings)
	}
	var document strings.Builder
	document.WriteString("version: 1\nagents:\n")
	for index, name := range []string{"personal", "work", "extra1", "extra2", "extra3", "extra4", "extra5", "extra6"} {
		document.WriteString("  " + name + ": {token_sha256: \"" + strings.Repeat(strconv.Itoa(index), 64) + "\"}\n")
	}
	document.WriteString(sample)
	configuration, loadError := Parse([]byte(document.String()), "/etc/secretkeeper", fakeOptions())
	if loadError != nil {
		test.Fatal(loadError)
	}
	if warnings = strings.Join(configuration.Warnings, "\n"); !strings.Contains(warnings, "any address: extra1, extra2, extra3, extra4, extra5 and 3 more;") {
		test.Errorf("many agents: %s", warnings)
	}
	bound := strings.ReplaceAll(header, `"}`, `", sources: [10.0.0.10]}`)
	if configuration, loadError = Parse([]byte(bound+sample), "/etc/secretkeeper", fakeOptions()); loadError != nil {
		test.Fatal(loadError)
	}
	if strings.Contains(strings.Join(configuration.Warnings, "\n"), "without sources") {
		test.Errorf("every agent has sources: %v", configuration.Warnings)
	}
}

func TestTokenHashFromEnvironment(test *testing.T) {
	environment := map[string]string{"WORK_HASH": hashWork + "\n", "METRICS_HASH": strings.Repeat("ab", 32), "BAD": "xyz"}
	options := fakeOptions()
	options.LookupEnvironment = func(variable string) (string, bool) {
		value, found := environment[variable]
		return value, found
	}
	document := strings.Replace(header, `"`+hashWork+`"`, "env:WORK_HASH", 1) + "listen: {metrics_token_sha256: env:METRICS_HASH}\nservices:\n  - {name: open, agents: [work], target: \"https://open.example.com:443\", inject: [], methods: [GET], paths: [/]}\n"
	configuration, loadError := Parse([]byte(document), "/etc/secretkeeper", options)
	if loadError != nil {
		test.Fatal(loadError)
	}
	want, _ := hex.DecodeString(hashWork)
	if work := configuration.agentsByName["work"]; !bytes.Equal(work.TokenHash[:], want) {
		test.Fatal("agent hash from env:WORK_HASH")
	}
	if !configuration.Listen.HasMetricsTokenHash || configuration.Listen.MetricsTokenHash[0] != 0xab {
		test.Fatal("metrics hash from env:METRICS_HASH")
	}
	if strings.Join(configuration.SecretEnvironment, ",") != "METRICS_HASH,WORK_HASH" {
		test.Fatalf("secret environment: %v", configuration.SecretEnvironment)
	}
	for reference, want := range map[string]string{
		"env:MISSING": "agents.work.token_sha256: environment variable is not set: MISSING",
		"env:BAD":     "agents.work.token_sha256: must be 64 hex digits",
		"env:1ABC":    "invalid environment variable name",
	} {
		broken := strings.Replace(header, `"`+hashWork+`"`, reference, 1) + "services: []"
		_, parseError := Parse([]byte(broken), "/etc/secretkeeper", options)
		if parseError == nil || !strings.Contains(parseError.Error(), want) {
			test.Errorf("%s: %v", reference, parseError)
		}
	}
}
