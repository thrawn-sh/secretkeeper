// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"path"
	"slices"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/gitproto"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

type Request struct {
	Agent  string
	Method string
	Target target.Target
}

type Match struct {
	Rule         *Rule
	Grant        *Grant // nil for git
	GitOperation gitproto.Operation
	Prefix       string // the matched path or repo pattern, for log_path: prefix
}

const (
	DenyNoRule   = "no_rule"
	DenyConflict = "rule_conflict"
	// A less specific rule would allow it, but the host has rules of its own.
	DenyShadowed = "host_shadowed"
)

// hostSpecificity orders target matches: pattern kind, fixed labels.
type hostSpecificity [2]int

// Match finds the rule that allows the request. Only the most specific host
// level counts (exact, "*", "**", then fixed labels); there the most specific
// path or repository pattern wins. Git requests need a git grant; a tie is
// denied.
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
	grant, specificity := mostSpecific(rule.Grants, requestSegments, func(grant *Grant) *PathPattern {
		if !grant.AllowsMethod(method) {
			return nil
		}
		return &grant.Path
	})
	if grant == nil {
		return nil, pathSpecificity{}, false
	}
	return &Match{Rule: rule, Grant: grant, Prefix: grant.Path.Text}, specificity, true
}

func (rule *Rule) matchGit(operation gitproto.Operation, repository []string) (*Match, pathSpecificity, bool) {
	git := rule.Git
	if git == nil || !git.allows(operation) {
		return nil, pathSpecificity{}, false
	}
	pattern, specificity := mostSpecific(git.Repositories, repository, func(pattern *PathPattern) *PathPattern { return pattern })
	if pattern == nil {
		return nil, pathSpecificity{}, false
	}
	return &Match{Rule: rule, GitOperation: operation, Prefix: "/" + pattern.Text}, specificity, true
}

// allows ignores which refs a push updates: that is checked from the body.
func (git *Git) allows(operation gitproto.Operation) bool {
	switch {
	case operation.IsFetch():
		return git.Fetch
	case operation.IsPush():
		return len(git.PushReferences) > 0
	}
	return false
}

// mostSpecific returns the best match; patternOf returns nil to skip an element.
func mostSpecific[Element any](elements []Element, segments []string, patternOf func(*Element) *PathPattern) (*Element, pathSpecificity) {
	var best *Element
	var bestSpecificity pathSpecificity
	for index := range elements {
		pattern := patternOf(&elements[index])
		if pattern == nil || !pattern.Match(segments) {
			continue
		}
		if specificity := pattern.specificity(); best == nil || comparePathSpecificity(specificity, bestSpecificity) > 0 {
			best, bestSpecificity = &elements[index], specificity
		}
	}
	return best, bestSpecificity
}

func comparePathSpecificity(first, second pathSpecificity) int {
	return slices.Compare(first[:], second[:])
}

func (git *Git) AllowsReference(reference string) bool {
	for _, pattern := range git.PushReferences {
		if matches, _ := path.Match(pattern, reference); matches {
			return true
		}
	}
	return false
}

func (git *Git) AllowsPushOption(option string) bool {
	for _, pattern := range git.PushOptions {
		if prefix, anyRest := strings.CutSuffix(pattern, "*"); anyRest && strings.HasPrefix(option, prefix) || pattern == option {
			return true
		}
	}
	return false
}

// AgentReaches reports whether any rule of the agent has this target.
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

// Finding says why one rule does not allow a request.
type Finding struct {
	Rule   string // ID of the rule
	Reason string // one of the Finding reasons
}

// Finding reasons: the first check a rule fails, in the order of Match.
const (
	// No target of the rule has this host, port or scheme.
	FindingHost   = "host"
	FindingPort   = "port"
	FindingScheme = "scheme"
	// No path granted for the method, none that fits, or only git grants.
	FindingMethod  = "method"
	FindingPath    = "path"
	FindingGitOnly = "git_only"
	// A git request: no git grant, not this operation, or no repository fits.
	FindingNotGit        = "not_git"
	FindingGitOperation  = "git_operation"
	FindingGitRepository = "git_repository"
	// The rule would allow it, but a more specific, better or equal rule decides.
	FindingShadowed     = DenyShadowed
	FindingLessSpecific = "less_specific"
	FindingConflict     = DenyConflict
	// Only for a request that Match allows.
	FindingAllows = "allows"
)

// Explain says for every rule of the agent why it does not allow the request.
func (configuration *Config) Explain(request Request) []Finding {
	operation, repository := gitproto.Classify(request.Method, request.Target.Segments, request.Target.RawQuery)
	type verdict struct {
		rule   *Rule
		reason string // of a rule that fails a check of its own
		host   hostSpecificity
		grant  pathSpecificity
	}
	var verdicts []verdict
	var bestHost hostSpecificity
	anyHost := false
	for _, rule := range configuration.Rules {
		if !rule.AllowsAgent(request.Agent) {
			continue
		}
		entry := verdict{rule: rule}
		host, targetMatches := rule.matchTarget(request.Target)
		if !targetMatches {
			entry.reason = rule.targetMismatch(request.Target)
			verdicts = append(verdicts, entry)
			continue
		}
		entry.host = host
		if !anyHost || compareHostSpecificity(host, bestHost) > 0 {
			bestHost, anyHost = host, true
		}
		_, grant, grantMatches := rule.matchGrant(request.Method, request.Target.Segments, operation, repository)
		if !grantMatches {
			entry.reason = rule.grantMismatch(request.Method, operation)
		}
		entry.grant = grant
		verdicts = append(verdicts, entry)
	}
	// As in Match: the best host level, there the best grant.
	var bestGrant pathSpecificity
	anyGrant, equalGrants := false, 0
	for _, entry := range verdicts {
		if entry.reason != "" || entry.host != bestHost {
			continue
		}
		switch comparison := comparePathSpecificity(entry.grant, bestGrant); {
		case !anyGrant || comparison > 0:
			bestGrant, anyGrant, equalGrants = entry.grant, true, 1
		case comparison == 0:
			equalGrants++
		}
	}
	findings := make([]Finding, 0, len(verdicts))
	for _, entry := range verdicts {
		reason := entry.reason
		switch {
		case reason != "":
		case entry.host != bestHost:
			reason = FindingShadowed
		case comparePathSpecificity(entry.grant, bestGrant) < 0:
			reason = FindingLessSpecific
		case equalGrants > 1:
			reason = FindingConflict
		default:
			reason = FindingAllows
		}
		findings = append(findings, Finding{Rule: entry.rule.ID, Reason: reason})
	}
	return findings
}

// targetMismatch names the scheme, else the port, else the host.
func (rule *Rule) targetMismatch(requestTarget target.Target) string {
	reason := FindingHost
	for _, ruleTarget := range rule.Targets {
		switch {
		case !ruleTarget.Host.Match(requestTarget.Host):
		case ruleTarget.Port == requestTarget.Port:
			return FindingScheme
		default:
			reason = FindingPort
		}
	}
	return reason
}

// grantMismatch explains a request that matchGrant refuses.
func (rule *Rule) grantMismatch(method string, operation gitproto.Operation) string {
	if operation != gitproto.None {
		switch {
		case rule.Git == nil:
			return FindingNotGit
		case !rule.Git.allows(operation):
			return FindingGitOperation
		}
		return FindingGitRepository
	}
	if len(rule.Grants) == 0 {
		return FindingGitOnly
	}
	for _, grant := range rule.Grants {
		if grant.AllowsMethod(method) {
			return FindingPath
		}
	}
	return FindingMethod
}
