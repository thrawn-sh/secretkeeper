// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"path"

	"code.shadowhunt.de/open-source/secretkeeper/internal/gitproto"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// Request is what a rule is matched against.
type Request struct {
	Agent  string
	Method string
	Target target.Target
}

// Match is the outcome of matching a request.
type Match struct {
	Rule         *Rule
	Grant        *Grant // nil for git
	GitOperation gitproto.Operation
	Prefix       string // the matched path or repo pattern, for log_path: prefix
}

// Deny reasons of Match.
const (
	DenyNoRule   = "no_rule"
	DenyConflict = "rule_conflict"
)

// pathSpecificity orders path or repository matches: segment count,
// literal segments, exact (1) before prefix (0).
type pathSpecificity [3]int

// hostSpecificity orders target matches: pattern kind, fixed labels.
type hostSpecificity [2]int

// Match finds the most specific rule that allows the request: exact host
// before "*" before "**", then more fixed labels, then the more specific
// path. Git smart-HTTP requests are only allowed by git grants. A tie is
// denied (the loader rejects the configurations that could tie).
func (configuration *Config) Match(request Request) (*Match, string) {
	operation, repository := gitproto.Classify(request.Method, request.Target.Segments, request.Target.RawQuery)
	var best *Match
	var bestSpecificity Specificity
	tie := false
	for _, rule := range configuration.Rules {
		if !rule.AllowsAgent(request.Agent) {
			continue
		}
		targetSpecificity, targetMatches := rule.matchTarget(request.Target)
		if !targetMatches {
			continue
		}
		match, grantSpecificity, grantMatches := rule.matchGrant(request.Method, request.Target.Segments, operation, repository)
		if !grantMatches {
			continue
		}
		specificity := Specificity{
			targetSpecificity[0], targetSpecificity[1],
			grantSpecificity[0], grantSpecificity[1], grantSpecificity[2],
		}
		switch {
		case best == nil || specificity.Compare(bestSpecificity) > 0:
			best, bestSpecificity, tie = match, specificity, false
		case specificity.Compare(bestSpecificity) == 0:
			tie = true
		}
	}
	switch {
	case best == nil:
		return nil, DenyNoRule
	case tie:
		return nil, DenyConflict
	}
	return best, ""
}

func (rule *Rule) matchTarget(requestTarget target.Target) (hostSpecificity, bool) {
	var best hostSpecificity
	found := false
	for _, ruleTarget := range rule.Targets {
		if ruleTarget.Port != requestTarget.Port || !ruleTarget.allowsScheme(requestTarget.Scheme) ||
			!ruleTarget.Host.Match(requestTarget.Host) {
			continue
		}
		candidate := hostSpecificity{int(ruleTarget.Host.Kind()), ruleTarget.Host.Labels()}
		if !found || candidate[0] > best[0] || (candidate[0] == best[0] && candidate[1] > best[1]) {
			best, found = candidate, true
		}
	}
	return best, found
}

func (rule *Rule) matchGrant(method string, requestSegments []string, operation gitproto.Operation, repository []string) (*Match, pathSpecificity, bool) {
	if operation != gitproto.None {
		return rule.matchGit(operation, repository)
	}
	var best *Grant
	var bestSpecificity pathSpecificity
	for index := range rule.Grants {
		grant := &rule.Grants[index]
		if !grant.AllowsMethod(method) || !grant.Path.Match(requestSegments) {
			continue
		}
		segmentCount, literals, exact := grant.Path.specificity()
		candidate := pathSpecificity{segmentCount, literals, exact}
		if best == nil || comparePathSpecificity(candidate, bestSpecificity) > 0 {
			best, bestSpecificity = grant, candidate
		}
	}
	if best == nil {
		return nil, pathSpecificity{}, false
	}
	return &Match{Rule: rule, Grant: best, Prefix: best.Path.Text}, bestSpecificity, true
}

func (rule *Rule) matchGit(operation gitproto.Operation, repository []string) (*Match, pathSpecificity, bool) {
	git := rule.Git
	if git == nil {
		return nil, pathSpecificity{}, false
	}
	switch {
	case operation.IsFetch() && !git.Fetch:
		return nil, pathSpecificity{}, false
	case operation.IsPush() && len(git.PushReferences) == 0:
		return nil, pathSpecificity{}, false
	case !operation.IsFetch() && !operation.IsPush():
		return nil, pathSpecificity{}, false
	}
	var best *RepoPattern
	var bestSpecificity pathSpecificity
	for index := range git.Repositories {
		repositoryPattern := &git.Repositories[index]
		if !repositoryPattern.Match(repository) {
			continue
		}
		segmentCount, literals := repositoryPattern.specificity()
		candidate := pathSpecificity{segmentCount, literals, 1}
		if best == nil || comparePathSpecificity(candidate, bestSpecificity) > 0 {
			best, bestSpecificity = repositoryPattern, candidate
		}
	}
	if best == nil {
		return nil, pathSpecificity{}, false
	}
	return &Match{Rule: rule, GitOperation: operation, Prefix: "/" + best.Text}, bestSpecificity, true
}

func comparePathSpecificity(first, second pathSpecificity) int {
	for index := range first {
		if first[index] != second[index] {
			if first[index] > second[index] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// AllowsReference reports whether a push may update the ref.
func (git *Git) AllowsReference(reference string) bool {
	for _, pattern := range git.PushReferences {
		if matches, _ := path.Match(pattern, reference); matches {
			return true
		}
	}
	return false
}

// AgentReaches reports whether any rule of the agent targets the given
// scheme, host and port (used to rewrite redirects into proxy form).
func (configuration *Config) AgentReaches(agent, scheme, host string, port int) bool {
	requestTarget := target.Target{Scheme: scheme, Host: host, Port: port}
	for _, rule := range configuration.Rules {
		if rule.AllowsAgent(agent) {
			if _, reaches := rule.matchTarget(requestTarget); reaches {
				return true
			}
		}
	}
	return false
}
