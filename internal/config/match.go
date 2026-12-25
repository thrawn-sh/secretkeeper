// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"path"
	"slices"
	"strings"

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
	// DenyShadowed: the host has rules of its own that do not allow the
	// request; a less specific (wildcard) rule would have.
	DenyShadowed = "host_shadowed"
)

// pathSpecificity orders path or repository matches: segment count,
// literal segments, exact (1) before prefix (0).
type pathSpecificity [3]int

// hostSpecificity orders target matches: pattern kind, fixed labels.
type hostSpecificity [2]int

// Match finds the rule that allows the request, in two steps:
//
//  1. Host: among the agent's rules whose target matches (scheme, port,
//     host), only the most specific host level counts: exact host before
//     "*" before "**", then more fixed labels. A host with its own rules
//     is decided by them alone; a wildcard rule never adds to them.
//  2. Grant: among the rules of that level, the most specific path or
//     repository pattern wins. Git smart-HTTP requests are only allowed by
//     git grants.
//
// Without a grant at the chosen level the request is denied: DenyShadowed
// if a less specific host level would have allowed it, else DenyNoRule. A
// tie is denied (the loader rejects the configurations that could tie).
func (configuration *Config) Match(request Request) (*Match, string) {
	type candidate struct {
		rule *Rule
		host hostSpecificity
	}
	var candidates []candidate
	var bestHost hostSpecificity
	for _, rule := range configuration.Rules {
		if !rule.AllowsAgent(request.Agent) {
			continue
		}
		host, targetMatches := rule.matchTarget(request.Target)
		if !targetMatches {
			continue
		}
		candidates = append(candidates, candidate{rule: rule, host: host})
		if len(candidates) == 1 || compareHostSpecificity(host, bestHost) > 0 {
			bestHost = host
		}
	}

	operation, repository := gitproto.Classify(request.Method, request.Target.Segments, request.Target.RawQuery)
	var best *Match
	var bestGrant pathSpecificity
	tie, shadowed := false, false
	for _, entry := range candidates {
		match, grant, grantMatches := entry.rule.matchGrant(request.Method, request.Target.Segments, operation, repository)
		if !grantMatches {
			continue
		}
		if entry.host != bestHost {
			shadowed = true
			continue
		}
		switch {
		case best == nil || comparePathSpecificity(grant, bestGrant) > 0:
			best, bestGrant, tie = match, grant, false
		case comparePathSpecificity(grant, bestGrant) == 0:
			tie = true
		}
	}
	switch {
	case best == nil && shadowed:
		return nil, DenyShadowed
	case best == nil:
		return nil, DenyNoRule
	case tie:
		return nil, DenyConflict
	}
	return best, ""
}

func compareHostSpecificity(first, second hostSpecificity) int {
	return slices.Compare(first[:], second[:])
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
	return slices.Compare(first[:], second[:])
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

// AllowsPushOption reports whether a push may carry the option.
func (git *Git) AllowsPushOption(option string) bool {
	for _, pattern := range git.PushOptions {
		if prefix, anyRest := strings.CutSuffix(pattern, "*"); anyRest && strings.HasPrefix(option, prefix) || pattern == option {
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
