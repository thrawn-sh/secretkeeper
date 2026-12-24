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
	Rule   *Rule
	Grant  *Grant // nil for git
	GitOp  gitproto.Operation
	Prefix string // the matched path or repo pattern, for log_path: prefix
}

// Deny reasons of Match.
const (
	DenyNoRule   = "no_rule"
	DenyConflict = "rule_conflict"
)

// Match finds the most specific rule that allows the request: exact host
// before "*" before "**", then more fixed labels, then the more specific
// path. Git smart-HTTP requests are only allowed by git grants. A tie is
// denied (the loader rejects the configurations that could tie).
func (c *Config) Match(req Request) (*Match, string) {
	op, repo := gitproto.Classify(req.Method, req.Target.Segments, req.Target.RawQuery)
	var best *Match
	var bestSpec Specificity
	tie := false
	for _, r := range c.Rules {
		if !r.AllowsAgent(req.Agent) {
			continue
		}
		hostSpec, ok := r.matchTarget(req.Target)
		if !ok {
			continue
		}
		m, pathSpec, ok := r.matchGrant(req.Method, req.Target.Segments, op, repo)
		if !ok {
			continue
		}
		spec := Specificity{hostSpec[0], hostSpec[1], pathSpec[0], pathSpec[1], pathSpec[2]}
		switch {
		case best == nil || spec.Compare(bestSpec) > 0:
			best, bestSpec, tie = m, spec, false
		case spec.Compare(bestSpec) == 0:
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

func (r *Rule) matchTarget(t target.Target) ([2]int, bool) {
	var best [2]int
	found := false
	for _, rt := range r.Targets {
		if rt.Port != t.Port || !rt.allowsScheme(t.Scheme) || !rt.Host.Match(t.Host) {
			continue
		}
		s := [2]int{int(rt.Host.Kind()), rt.Host.Labels()}
		if !found || s[0] > best[0] || (s[0] == best[0] && s[1] > best[1]) {
			best, found = s, true
		}
	}
	return best, found
}

func (r *Rule) matchGrant(method string, segs []string, op gitproto.Operation, repo []string) (*Match, [3]int, bool) {
	if op != gitproto.None {
		g := r.Git
		if g == nil {
			return nil, [3]int{}, false
		}
		switch {
		case op.IsFetch() && !g.Fetch:
			return nil, [3]int{}, false
		case op.IsPush() && len(g.PushRefs) == 0:
			return nil, [3]int{}, false
		case !op.IsFetch() && !op.IsPush():
			return nil, [3]int{}, false
		}
		var best *RepoPattern
		var bs [3]int
		for i := range g.Repos {
			rp := &g.Repos[i]
			if !rp.Match(repo) {
				continue
			}
			n, lit := rp.spec()
			s := [3]int{n, lit, 1}
			if best == nil || cmp3(s, bs) > 0 {
				best, bs = rp, s
			}
		}
		if best == nil {
			return nil, [3]int{}, false
		}
		return &Match{Rule: r, GitOp: op, Prefix: "/" + best.Text}, bs, true
	}
	var best *Grant
	var bs [3]int
	for i := range r.Grants {
		g := &r.Grants[i]
		if !g.AllowsMethod(method) || !g.Path.Match(segs) {
			continue
		}
		n, lit, exact := g.Path.spec()
		s := [3]int{n, lit, exact}
		if best == nil || cmp3(s, bs) > 0 {
			best, bs = g, s
		}
	}
	if best == nil {
		return nil, [3]int{}, false
	}
	return &Match{Rule: r, Grant: best, Prefix: best.Path.Text}, bs, true
}

func cmp3(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] > b[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// AllowsRef reports whether a push may update the ref.
func (g *Git) AllowsRef(ref string) bool {
	for _, p := range g.PushRefs {
		if ok, _ := path.Match(p, ref); ok {
			return true
		}
	}
	return false
}

// AgentReaches reports whether any rule of the agent targets the given
// scheme, host and port (used to rewrite redirects into proxy form).
func (c *Config) AgentReaches(agent, scheme, host string, port int) bool {
	t := target.Target{Scheme: scheme, Host: host, Port: port}
	for _, r := range c.Rules {
		if r.AllowsAgent(agent) {
			if _, ok := r.matchTarget(t); ok {
				return true
			}
		}
	}
	return false
}
