// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func fakeOpts() Options {
	return Options{
		LoadSecret: func(name, p string) (*secret.Value, error) {
			if strings.Contains(p, "missing") {
				return nil, errors.New("secret \"" + name + "\": file does not exist")
			}
			return secret.New(name, []byte("value-"+filepath.Base(p)+"-long")), nil
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
}

const header = `
version: 1
agents:
  personal: {token_sha256: "` + hashA + `"}
  work: {token_sha256: "` + hashB + `", sources: [10.0.0.11, 10.1.0.0/16]}
`

func mustParse(t *testing.T, services string) *Config {
	t.Helper()
	cfg, err := Parse([]byte(header+services), "/etc/secretkeeper", fakeOpts())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return cfg
}

func parseErr(t *testing.T, doc string) string {
	t.Helper()
	_, err := Parse([]byte(doc), "/etc/secretkeeper", fakeOpts())
	if err == nil {
		t.Fatalf("expected an error for:\n%s", doc)
	}
	return err.Error()
}

func TestExampleConfig(t *testing.T) {
	data, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The example has placeholders instead of hashes.
	re := regexp.MustCompile(`"<sha256 of the agent token>"`)
	n := 0
	data = re.ReplaceAllFunc(data, func([]byte) []byte {
		n++
		return []byte(`"` + strings.Repeat(string(rune('a'+n)), 64) + `"`)
	})
	cfg, err := Parse(data, ".", fakeOpts())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) < 10 {
		t.Fatalf("only %d rules", len(cfg.Rules))
	}
	for _, w := range cfg.Warnings {
		t.Logf("warning: %s", w)
	}
}

func TestStrictYAML(t *testing.T) {
	tests := []struct{ doc, want string }{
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
	for _, tt := range tests {
		if got := parseErr(t, tt.doc); !strings.Contains(got, tt.want) {
			t.Errorf("error %q does not contain %q", got, tt.want)
		}
	}
}

func TestLoadChecks(t *testing.T) {
	svc := func(s string) string { return header + "services:\n" + s }
	tests := []struct{ doc, want string }{
		{strings.Replace(header, "version: 1", "version: 2", 1) + "services: []", "version: must be 1"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
`), "service without grant"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    rules: []
`), "rules is empty"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
    rules: [{name: r, methods: [GET], paths: [/x]}]
`), "use one form"},
		{svc(`  - name: a
    agents: [nobody]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
`), "unknown agent"},
		{svc(`  - name: a
    target: https://a.example.com:443
    methods: [GET]
    paths: [/]
`), "no agents"},
		{svc(`  - name: a
    agents: [personal]
    methods: [GET]
    paths: [/]
`), "no target"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com
    methods: [GET]
    paths: [/]
`), "port is required"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443/path
    methods: [GET]
    paths: [/]
`), "without path"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "{secret} needs secret"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    secret: /run/secrets/missing
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "file does not exist"},
		{svc(`  - name: a
    agents: [personal]
    target: http://a.example.com:80
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "secret over http/ws"},
		{svc(`  - name: a
    agents: [personal]
    target: "https://**.example.com:443"
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "broad_secret"},
		{svc(`  - name: a
    agents: [personal]
    target: "https://*.com:443"
    methods: [GET]
    paths: [/]
`), "public suffix"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: Host, value: x}]
    methods: [GET]
    paths: [/]
`), "cannot be injected"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: Proxy-Authorization, value: x}]
    methods: [GET]
    paths: [/]
`), "cannot be injected"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "x"}, {basic: {user: u, password: "{secret}"}}]
    methods: [GET]
    paths: [/]
`), "Authorization injected twice"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: X-A, query: a, value: x}]
    methods: [GET]
    paths: [/]
`), "exactly one of"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    inject: [{header: X-A, value: "{secrets}"}]
    methods: [GET]
    paths: [/]
`), "unknown placeholder"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [get]
    paths: [/]
`), "upper-case"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/a/../b]
`), "dot segment"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
    paths: [/a*/b]
`), "whole segment"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    methods: [GET]
`), "methods and paths must both"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    git: {repos: [org/*]}
`), "git grants nothing"},
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    git: {repos: [org/*], push_refs: [heads/x]}
`), "must start with refs/"},
		{svc(`  - name: a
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
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    rules:
      - {name: r, methods: [GET], paths: [/]}
      - {name: r, methods: [POST], paths: [/]}
`), "duplicate rule name"},
		{svc(`  - name: a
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
		{svc(`  - name: a
    agents: [personal]
    target: https://a.example.com:443
    rules:
      - {name: r1, git: {repos: [org/*], fetch: true}}
      - {name: r2, git: {repos: ["org/*.git"], fetch: true}}
`), "git repos"},
		{strings.Replace(header, hashB, hashA, 1) + "services: []", "same token"},
		{strings.Replace(header, hashB, "xyz", 1) + "services: []", "64 hex digits"},
	}
	for _, tt := range tests {
		if got := parseErr(t, tt.doc); !strings.Contains(got, tt.want) {
			t.Errorf("error does not contain %q:\n%s", tt.want, got)
		}
	}
}

func TestErrorsNeverContainSecretValues(t *testing.T) {
	opts := fakeOpts()
	_, err := Parse([]byte(header+`services:
  - name: a
    agents: [personal]
    target: http://a.example.com:80
    secret: /run/secrets/a
    inject: [{header: Authorization, value: "Bearer {secret}"}]
    methods: [GET]
    paths: [/]
`), "/", opts)
	if err == nil || strings.Contains(err.Error(), "value-a-long") {
		t.Fatalf("err = %v", err)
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

func req(agent, method, uri string) Request {
	tg, err := target.Parse(uri)
	if err != nil {
		panic(err)
	}
	return Request{Agent: agent, Method: method, Target: tg}
}

func TestMatch(t *testing.T) {
	cfg := mustParse(t, sample)
	tests := []struct {
		agent, method, uri string
		rule               string
		deny               string
	}{
		{"personal", "GET", "/https/git.example.com/443/api/v1/repos", "gitea/api-read", ""},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos", "", DenyNoRule},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos/org/x/issues", "gitea/issues", ""},
		{"personal", "POST", "/https/git.example.com/443/api/v1/repos/other/x/issues", "", DenyNoRule},
		{"personal", "GET", "/https/git.example.com/443/api/v1", "wild", ""}, // not gitea: prefix needs more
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
		// exact host before wildcard: git.example.com GET / is not granted by
		// gitea, so the wildcard rule applies
		{"personal", "GET", "/https/git.example.com/443/", "wild", ""},
		// zones
		{"work", "GET", "/https/git.example.com/443/api/v1/repos", "work-gitea", ""},
		{"work", "DELETE", "/https/git.example.com/443/anything", "work-gitea", ""},
		{"work", "GET", "/https/git.example.com/443/org/repo.git/info/refs?service=git-upload-pack", "", DenyNoRule},
		{"work", "GET", "/https/a.example.com/443/x", "", DenyNoRule},
		{"nobody", "GET", "/https/a.example.com/443/x", "", DenyNoRule},
	}
	for _, tt := range tests {
		m, deny := cfg.Match(req(tt.agent, tt.method, tt.uri))
		got := ""
		if m != nil {
			got = m.Rule.ID
		}
		if got != tt.rule || deny != tt.deny {
			t.Errorf("%s %s %s = %q %q, want %q %q", tt.agent, tt.method, tt.uri, got, deny, tt.rule, tt.deny)
		}
	}
}

func TestPathSpecificity(t *testing.T) {
	cfg := mustParse(t, `services:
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
	tests := map[string]string{
		"/https/a.example.com/443/":           "s/root",
		"/https/a.example.com/443/api/y":      "s/api",
		"/https/a.example.com/443/api/v2/x":   "s/wild",
		"/https/a.example.com/443/api/v1/x":   "s/lit",
		"/https/a.example.com/443/api/v1/x/y": "s/pre",
	}
	for uri, want := range tests {
		m, deny := cfg.Match(req("personal", "GET", uri))
		if m == nil || m.Rule.ID != want {
			t.Errorf("%s: %v %s, want %s", uri, m, deny, want)
		}
	}
}

func TestInheritanceAndSecrets(t *testing.T) {
	cfg := mustParse(t, sample)
	r := cfg.Rules[0]
	if r.ID != "gitea/api-read" || len(r.Inject) != 1 || len(r.Secrets) != 1 || r.Secrets[0].Name() != "gitea" {
		t.Fatalf("inherit: %+v", r)
	}
	wild := cfg.Rules[3]
	if wild.ID != "wild" || len(wild.Inject) != 0 || wild.UsesSecret() {
		t.Fatalf("inject: [] not respected: %+v", wild)
	}
	w := cfg.Rules[4]
	if w.Secrets[0].Name() != "work-gitea.api" {
		t.Fatalf("secrets map name: %s", w.Secrets[0].Name())
	}
	if !cfg.Rules[2].Git.AllowsRef("refs/heads/agent/x") || cfg.Rules[2].Git.AllowsRef("refs/heads/main") {
		t.Fatal("AllowsRef")
	}
	if len(cfg.Secrets) != 2 {
		t.Fatalf("secrets: %d", len(cfg.Secrets))
	}
}

func TestEgress(t *testing.T) {
	cfg := mustParse(t, `egress:
  default: deny
  allow: ["**.wikipedia.org", "pkg.go.dev", "example.org:8443"]
`+sample)
	tests := []struct {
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
	for _, tt := range tests {
		if got := cfg.EgressAllowed(tt.host, tt.port); got != tt.want {
			t.Errorf("%s:%d = %v", tt.host, tt.port, got)
		}
	}
	if !cfg.ServiceHost("git.example.com") || !cfg.ServiceHost("x.y.example.com") || cfg.ServiceHost("pkg.go.dev") {
		t.Fatal("ServiceHost")
	}
	allow := mustParse(t, "egress: {default: allow, deny: [\"*.bad.example\"]}\n"+sample)
	if allow.EgressAllowed("x.bad.example", 443) || !allow.EgressAllowed("good.example", 443) {
		t.Fatal("default allow")
	}
}

func TestAgentSources(t *testing.T) {
	cfg := mustParse(t, sample)
	w := cfg.Agent("work")
	for addr, want := range map[string]bool{"10.0.0.11": true, "10.0.0.12": false, "10.1.2.3": true, "::ffff:10.0.0.11": true} {
		if got := w.AllowsSource(mustAddr(addr)); got != want {
			t.Errorf("%s = %v", addr, got)
		}
	}
	if !cfg.Agent("personal").AllowsSource(mustAddr("192.0.2.1")) {
		t.Error("no sources means any")
	}
}
