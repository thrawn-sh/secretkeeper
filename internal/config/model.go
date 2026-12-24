// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"crypto/x509"
	"net/netip"
	"slices"
	"strconv"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// Config is a validated, compiled configuration. It is immutable once
// loaded; a reload builds a new one.
type Config struct {
	Listen   Listen
	Log      Log
	Agents   []*Agent // sorted by name
	Egress   Egress
	Rules    []*Rule           // in file order
	Secrets  []*secret.Value   // all loaded secrets, sorted by name
	Files    []string          // config and secret files, for change detection
	Warnings []string          // non-fatal findings, logged at load
	agents   map[string]*Agent // lookup only, never iterated
}

// Listen holds the listen addresses; an empty Health disables it.
type Listen struct {
	Proxy  string
	Health string
}

// Log holds the logging defaults from the file (environment wins).
type Log struct {
	Level  string
	Format string
}

// Agent is an agent identity.
type Agent struct {
	Name      string
	TokenHash [32]byte
	Sources   []netip.Prefix // empty: any source
}

// Agent returns the agent with the given name.
func (c *Config) Agent(name string) *Agent { return c.agents[name] }

// AllowsSource reports whether the agent may connect from addr.
func (a *Agent) AllowsSource(addr netip.Addr) bool {
	if len(a.Sources) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, p := range a.Sources {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Egress holds the CONNECT pass-through policy.
type Egress struct {
	DefaultAllow bool
	Allow        []HostPort
	Deny         []HostPort
}

// HostPort is a host pattern with a port.
type HostPort struct {
	Host hostmatch.Pattern
	Port int
}

func (h HostPort) String() string { return h.Host.String() + ":" + strconv.Itoa(h.Port) }

// Rule is one compiled rule (a service in simple form is one rule).
type Rule struct {
	ID               string // "service/rule" or "service"
	Service          string
	Agents           []string // sorted
	Targets          []Target
	Inject           []Inject
	Secrets          []*secret.Value // secrets used by Inject, sorted by name
	PrivateCIDRs     []netip.Prefix
	RootCAs          *x509.CertPool // nil: system roots
	Grants           []Grant
	Git              *Git
	RewriteResponses bool
	LogPathPrefix    bool
	BroadSecret      bool
	agentSet         map[string]bool
}

// AllowsAgent reports whether the agent may use the rule.
func (r *Rule) AllowsAgent(name string) bool { return r.agentSet[name] }

// UsesSecret reports whether the rule injects at least one secret.
func (r *Rule) UsesSecret() bool { return len(r.Secrets) > 0 }

// Target is a rule target: scheme, host pattern, port.
type Target struct {
	Scheme string // https, http, wss, ws
	Host   hostmatch.Pattern
	Port   int
}

func (t Target) String() string {
	return t.Scheme + "://" + t.Host.String() + ":" + strconv.Itoa(t.Port)
}

// schemeClass groups schemes that share a target: https covers wss.
func schemeClass(s string) string {
	if s == "https" || s == "wss" {
		return "tls"
	}
	return "plain"
}

// allowsScheme reports whether a request scheme fits the target scheme.
func (t Target) allowsScheme(req string) bool {
	switch t.Scheme {
	case "https":
		return req == "https" || req == "wss"
	case "http":
		return req == "http" || req == "ws"
	default:
		return req == t.Scheme
	}
}

// InjectKind is where a value is injected.
type InjectKind int

// Injection kinds.
const (
	InjectHeader InjectKind = iota
	InjectQuery
	InjectWSSubprotocol
	InjectBasic
)

// Inject is one compiled injection.
type Inject struct {
	Kind  InjectKind
	Name  string   // canonical header name, or query parameter
	Value Template // header/query/subprotocol value, or basic password
	User  Template // basic user
}

// Template is a value with literal parts and secret placeholders.
type Template struct {
	Parts []TemplatePart
}

// TemplatePart is a literal or a secret.
type TemplatePart struct {
	Literal string
	Secret  *secret.Value
}

// Secrets returns the secrets used by the template.
func (t Template) Secrets() []*secret.Value {
	var out []*secret.Value
	for _, p := range t.Parts {
		if p.Secret != nil {
			out = append(out, p.Secret)
		}
	}
	return out
}

// Grant allows methods on a path pattern.
type Grant struct {
	Methods   []string // sorted; empty with AnyMethod
	AnyMethod bool
	Path      PathPattern
}

// AllowsMethod reports whether the method is granted.
func (g Grant) AllowsMethod(m string) bool { return g.AnyMethod || slices.Contains(g.Methods, m) }

// PathPattern is a parsed path pattern.
type PathPattern struct {
	Text     string
	Segments []string // decoded; "*" matches one non-empty segment
	Prefix   bool     // trailing "/": matches deeper paths
}

// Match matches decoded request segments.
func (p PathPattern) Match(segs []string) bool {
	if p.Prefix {
		if len(segs) <= len(p.Segments) {
			return false
		}
	} else if len(segs) != len(p.Segments) {
		return false
	}
	for i, ps := range p.Segments {
		if ps == "*" {
			if segs[i] == "" {
				return false
			}
		} else if segs[i] != ps {
			return false
		}
	}
	return true
}

// Specificity is a specificity tuple; compare with Compare.
type Specificity [5]int

// Compare returns -1, 0 or 1.
func (s Specificity) Compare(o Specificity) int { return slices.Compare(s[:], o[:]) }

func (p PathPattern) spec() (segs, literals, exact int) {
	for _, s := range p.Segments {
		if s != "*" {
			literals++
		}
	}
	if !p.Prefix {
		exact = 1
	}
	return len(p.Segments), literals, exact
}

// Git holds smart-HTTP permissions.
type Git struct {
	Repos    []RepoPattern
	Fetch    bool
	PushRefs []string // path.Match patterns
}

// RepoPattern is a repository pattern ("org/*").
type RepoPattern struct {
	Text     string
	Segments []string
}

// Match matches repository segments (".git" already removed).
func (r RepoPattern) Match(segs []string) bool {
	if len(segs) != len(r.Segments) {
		return false
	}
	for i, ps := range r.Segments {
		if ps == "*" {
			if segs[i] == "" {
				return false
			}
		} else if segs[i] != ps {
			return false
		}
	}
	return true
}

func (r RepoPattern) spec() (segs, literals int) {
	for _, s := range r.Segments {
		if s != "*" {
			literals++
		}
	}
	return len(r.Segments), literals
}

// ServiceHost reports whether any rule targets the host (any port, any
// agent). Such hosts are never reachable through egress.
func (c *Config) ServiceHost(host string) bool {
	for _, r := range c.Rules {
		for _, t := range r.Targets {
			if t.Host.Match(host) {
				return true
			}
		}
	}
	return false
}

// EgressAllowed applies the egress lists (not the service-host or SSRF
// checks).
func (c *Config) EgressAllowed(host string, port int) bool {
	match := func(list []HostPort) bool {
		for _, hp := range list {
			if hp.Port == port && hp.Host.Match(host) {
				return true
			}
		}
		return false
	}
	if c.Egress.DefaultAllow {
		return !match(c.Egress.Deny)
	}
	return match(c.Egress.Allow)
}
