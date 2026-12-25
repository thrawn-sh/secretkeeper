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

// allows reports whether the rule grants the operation at all: fetching
// with fetch, pushing with push_refs (which refs is checked later, from
// the body).
func (git *Git) allows(operation gitproto.Operation) bool {
	switch {
	case operation.IsFetch():
		return git.Fetch
	case operation.IsPush():
		return len(git.PushReferences) > 0
	}
	return false
}

// mostSpecific returns the element whose pattern matches the segments and
// ranks highest, with its rank; nil when none matches. patternOf returns
// the pattern of an element, or nil for an element that is not eligible.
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

// Finding says why one rule does not allow a request.
type Finding struct {
	Rule   string // ID of the rule
	Reason string // one of the Finding reasons
}

// Reasons of a Finding: the first check the rule fails, in the order Match
// applies them.
const (
	// The rule has no target with this host, this port or this scheme.
	FindingHost   = "host"
	FindingPort   = "port"
	FindingScheme = "scheme"
	// No path of the rule is granted for the method, or no granted path
	// fits. A rule with git grants only allows no other request.
	FindingMethod  = "method"
	FindingPath    = "path"
	FindingGitOnly = "git_only"
	// The request is git smart HTTP: the rule has no git grant, does not
	// grant the operation (fetch, push), or no repository fits.
	FindingNotGit        = "not_git"
	FindingGitOperation  = "git_operation"
	FindingGitRepository = "git_repository"
	// The rule would allow the request, but it does not count: a rule for
	// a more specific host decides, another rule of the same host fits
	// better, or another one fits equally well.
	FindingShadowed     = DenyShadowed
	FindingLessSpecific = "less_specific"
	FindingConflict     = DenyConflict
	// The rule allows the request (only for a request that Match allows).
	FindingAllows = "allows"
)

// Explain returns for every rule of the request's agent why it does not
// allow the request, in the order of the configuration. It is for
// troubleshooting a denial and names rules and reasons only, nothing of the
// request.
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
	// Among the rules that pass their own checks, Match takes the best
	// host level and there the best grant.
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

// targetMismatch says what keeps the request from the targets of the
// rule: the scheme where a target has the host and the port, else the
// port where one has the host, else the host.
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

// grantMismatch says what keeps the request from the grants of the rule,
// for a request that matchGrant refuses.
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
