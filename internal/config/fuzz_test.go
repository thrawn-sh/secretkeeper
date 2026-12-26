// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// fuzzSecretValue is what every secret of a fuzzed configuration holds; no
// error and no warning may contain it.
const fuzzSecretValue = "fuzz-secret-value-0123456789abcdef"

// FuzzParse loads arbitrary documents. The loader must not panic, must not
// name a secret value, and what it accepts must keep the promises the rest
// of the proxy relies on.
func FuzzParse(fuzzTarget *testing.F) {
	fuzzTarget.Add([]byte(header + sample))
	if example, readError := os.ReadFile("../../config.example.yaml"); readError == nil {
		fuzzTarget.Add([]byte(strings.ReplaceAll(string(example), `"<sha256 of the agent token>"`, `"`+hashPersonal+`"`)))
	}
	for _, seed := range []string{
		"",
		"version: 1\n",
		header + "egress:\n  default: deny\n  allow: [\"**.example.org\", \"registry.example.com:8443\"]\n  agents:\n    personal: {allow: [pypi.example.org]}\nservices:\n  - {name: open, agents: [personal], target: \"https://docs.example.org:443\", inject: [], methods: [GET], paths: [/]}\n",
		header + "services:\n  - name: s\n    agents: [personal]\n    target: \"https://**.example.com:443\"\n    secret: /run/secrets/s\n    broad_secret: true\n    inject: [{query: token, value: \"{secret}\"}]\n    methods: [\"*\"]\n    paths: [/, /a/*/b, /c%2Fd]\n",
		header + "services:\n  - name: g\n    agents: [personal, work]\n    targets: [\"https://git.example.com:443\", \"http://10.0.0.5:3000\"]\n    private_cidrs: [10.0.0.5/32]\n    inject: []\n    git: {repos: [org/*, \"*/repo\"], fetch: true, push_refs: [refs/heads/agent/*], push_options: [ci.skip]}\n",
		header + "services:\n  - name: b\n    agents: [work]\n    target: https://api.example.com:443\n    secrets: {user: env:FUZZ_USER, password: /run/secrets/p}\n    inject: [{basic: {user: \"{secret.user}\", password: \"{secret.password}\"}}]\n    forward_credentials: [Cookie, Set-Cookie, \"?token\"]\n    rules:\n      - {name: one, methods: [GET], paths: [/v1/], log_path: prefix}\n      - {name: two, methods: [POST], paths: [/v1/x], rewrite_responses: false}\n",
		"version: 1\nlisten: {proxy: \":8080\", health: \"\", max_connections: 10, max_connections_per_source: 2, shutdown_seconds: 0, response_idle_seconds: 60, tunnel_idle_seconds: 30}\nlog: {level: debug, format: text}\nagents:\n  a: {token_sha256: \"" + hashPersonal + "\", max_concurrent_requests: 1, max_requests_per_minute: 1}\nservices:\n  - {name: plain, agents: [a], target: \"http://10.0.0.7:8080\", private_cidrs: [10.0.0.7/32], inject: [], methods: [GET, HEAD], paths: [/status]}\n",
		header + "services:\n  - name: w\n    agents: [personal]\n    target: \"wss://stream.example.com:443\"\n    websocket: true\n    inject: []\n    rules:\n      - {name: socket, methods: [GET], paths: [/socket]}\n      - {name: rest, target: \"https://stream.example.com:443\", websocket: false, methods: [GET], paths: [/v1/]}\n",
		"agents: &anchor\n  a: *anchor\n",
		"version: 1\nagents:\n  a: {token_sha256: !!binary aGVsbG8=}\n",
	} {
		fuzzTarget.Add([]byte(seed))
	}
	options := Options{
		LoadSecret: func(name, _ string) (*secret.Value, error) { return secret.New(name, []byte(fuzzSecretValue)), nil },
		LookupEnvironment: func(variable string) (string, bool) {
			return fuzzSecretValue, strings.HasPrefix(variable, "FUZZ_")
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	fuzzTarget.Fuzz(func(test *testing.T, document []byte) {
		configuration, loadError := Parse(document, "/etc/secretkeeper", options)
		if loadError != nil {
			var problems *Error
			if !errors.As(loadError, &problems) || len(problems.Problems) == 0 {
				test.Fatalf("an error without problems: %v", loadError)
			}
			if strings.Contains(loadError.Error(), fuzzSecretValue) {
				test.Fatalf("the error names a secret value: %v", loadError)
			}
			return
		}
		for _, warning := range configuration.Warnings {
			if strings.Contains(warning, fuzzSecretValue) {
				test.Fatalf("a warning names a secret value: %s", warning)
			}
		}
		if len(configuration.Agents) == 0 {
			test.Fatal("a configuration without agents was accepted")
		}
		for _, agent := range configuration.Agents {
			if agent.Name == "" || configuration.agentsByName[agent.Name] != agent || agent.MaxConcurrentRequests < 1 || agent.MaxRequestsPerMinute < 1 {
				test.Fatalf("agent %+v", agent)
			}
		}
		if configuration.Listen.MaxConnections < 1 || configuration.Listen.MaxConnectionsPerSource < 1 ||
			configuration.Listen.MaxConnectionsPerSource > configuration.Listen.MaxConnections || configuration.Listen.Shutdown < 0 ||
			configuration.Listen.ResponseIdle <= 0 || configuration.Listen.TunnelIdle <= 0 {
			test.Fatalf("listen %+v", configuration.Listen)
		}
		identifiers := map[string]bool{}
		for _, rule := range configuration.Rules {
			if rule.ID == "" || identifiers[rule.ID] {
				test.Fatalf("rule identifier %q is empty or used twice", rule.ID)
			}
			identifiers[rule.ID] = true
			checkFuzzedRule(test, configuration, rule)
		}
	})
}

// checkFuzzedRule checks one rule of an accepted configuration.
func checkFuzzedRule(test *testing.T, configuration *Config, rule *Rule) {
	if len(rule.Agents) == 0 || len(rule.Targets) == 0 {
		test.Fatalf("rule %s without agents or targets", rule.ID)
	}
	for _, agent := range rule.Agents {
		if configuration.agentsByName[agent] == nil || !rule.AllowsAgent(agent) {
			test.Fatalf("rule %s names the unknown agent %q", rule.ID, agent)
		}
	}
	if len(rule.Grants) == 0 && rule.Git == nil {
		test.Fatalf("rule %s grants nothing", rule.ID)
	}
	if rule.Git != nil && !rule.Git.Fetch && len(rule.Git.PushReferences) == 0 {
		test.Fatalf("rule %s has a git block that grants nothing", rule.ID)
	}
	for _, grant := range rule.Grants {
		if !grant.AnyMethod && len(grant.Methods) == 0 {
			test.Fatalf("rule %s has a grant without methods", rule.ID)
		}
		for _, method := range grant.Methods {
			if method == "TRACE" || method == "TRACK" || method == "CONNECT" {
				test.Fatalf("rule %s grants %s", rule.ID, method)
			}
		}
	}
	for _, ruleTarget := range rule.Targets {
		if ruleTarget.Port < 1 || ruleTarget.Port > 65535 {
			test.Fatalf("rule %s: port %d", rule.ID, ruleTarget.Port)
		}
		plain := false
		switch ruleTarget.Scheme {
		case "https", "wss":
		case "http", "ws":
			plain = true
		default:
			test.Fatalf("rule %s: scheme %q", rule.ID, ruleTarget.Scheme)
		}
		// A target that is only good for WebSockets sits on a rule that
		// allows them.
		if (ruleTarget.Scheme == "wss" || ruleTarget.Scheme == "ws") && !rule.WebSocket {
			test.Fatalf("rule %s has the target %s and does not allow WebSockets", rule.ID, ruleTarget)
		}
		// A secret never goes out without TLS, and to every subdomain only
		// when the rule says so.
		if rule.UsesSecret() && plain {
			test.Fatalf("rule %s sends a secret to %s", rule.ID, ruleTarget)
		}
		if rule.UsesSecret() && ruleTarget.Host.Kind() == hostmatch.Many && !rule.BroadSecret {
			test.Fatalf("rule %s sends a secret to %s without broad_secret", rule.ID, ruleTarget)
		}
		if ruleTarget.Host.Kind() != hostmatch.Exact {
			continue
		}
		// A request for the target itself: matching and explaining agree,
		// for every agent and for paths the rule may or may not grant.
		for _, agent := range configuration.Agents {
			for _, method := range []string{"GET", "POST"} {
				for _, path := range []string{"/", "/v1/x", "/org/repo.git/info/refs?service=git-upload-pack", "/org/repo.git/git-receive-pack"} {
					requestTarget, parseError := target.Parse("/" + ruleTarget.Scheme + "/" + ruleTarget.Host.String() + "/" + strconv.Itoa(ruleTarget.Port) + path)
					if parseError != nil {
						continue
					}
					request := Request{Agent: agent.Name, Method: method, Target: requestTarget}
					match, deny := configuration.Match(request)
					allowing := 0
					for _, finding := range configuration.Explain(request) {
						if finding.Reason == FindingAllows {
							allowing++
						}
					}
					if (match != nil) != (allowing == 1) || (match == nil) == (deny == "") {
						test.Fatalf("%s %s %s: match %v, deny %q, %d rules allow", agent.Name, method, requestTarget.Base()+path, match != nil, deny, allowing)
					}
					if match != nil && !match.Rule.AllowsAgent(agent.Name) {
						test.Fatalf("%s is allowed by rule %s of another agent", agent.Name, match.Rule.ID)
					}
				}
			}
		}
	}
}
