// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"crypto/x509"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// Config is a validated, compiled configuration. It is immutable once
// loaded; changes take effect only after a restart.
type Config struct {
	Listen  Listen
	Log     Log
	Agents  []*Agent // sorted by name
	Egress  Egress
	Rules   []*Rule         // in file order
	Secrets []*secret.Value // all loaded secrets, sorted by name
	// SecretEnvironment names the environment variables secrets were read
	// from ("env:NAME"); serve removes them from its environment.
	SecretEnvironment []string
	Warnings          []string          // non-fatal findings, logged at load
	agentsByName      map[string]*Agent // for the loader's lookups, never iterated
}

// Listen holds the listen addresses and the limits of the proxy port; an
// empty Health disables the health port.
type Listen struct {
	Proxy  string
	Health string
	// MaxConnections is how many connections the proxy port holds at the
	// same time: every open request, stream, tunnel and idle keep-alive
	// connection is one.
	MaxConnections int
	// MaxConnectionsPerSource is how many of them one source address may
	// hold.
	MaxConnectionsPerSource int
	// Shutdown is how long open requests may finish after a stop signal
	// before they are cut.
	Shutdown time.Duration
	// ResponseIdle is how long an upstream may be silent: until its
	// response header arrives, and in the middle of a body.
	ResponseIdle time.Duration
	// TunnelIdle is how long a CONNECT tunnel or a WebSocket may be
	// without traffic in either direction.
	TunnelIdle time.Duration
	// MetricsTokenHash is the SHA-256 of the token /metrics wants from
	// clients that are not on loopback. Without it, only loopback gets
	// metrics.
	MetricsTokenHash    [32]byte
	HasMetricsTokenHash bool
}

// Defaults and bounds of the limits in the listen block. Without a value
// of its own, one source address may hold a quarter of the connections.
const (
	DefaultMaxConnections  = 1024
	maximumConnections     = 1000000
	sourceShare            = 4
	DefaultShutdownSeconds = 10
	maximumShutdownSeconds = 3600
	// An LLM request without streaming sends nothing until the answer is
	// complete, so the upstream gets a quarter of an hour. A tunnel or
	// WebSocket holds a slot of its agent and gets less.
	DefaultResponseIdleSeconds = 900
	DefaultTunnelIdleSeconds   = 300
	maximumIdleSeconds         = 86400
)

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
	// MaxConcurrentRequests limits the requests, streams and tunnels the
	// agent may have open at the same time.
	MaxConcurrentRequests int
	// MaxRequestsPerMinute is the request allowance of the agent: this
	// many at once, refilled evenly at this rate.
	MaxRequestsPerMinute int
}

// DefaultMaxConcurrentRequests applies when an agent sets no limit.
const DefaultMaxConcurrentRequests = 64

// maximumConcurrentRequests is the highest limit accepted.
const maximumConcurrentRequests = 10000

// DefaultMaxRequestsPerMinute applies when an agent sets no rate. It is
// several times what the loop of a coding agent sends and far below what a
// runaway loop can send, and it keeps the audit log whole: journald drops
// what one service logs beyond 10000 lines in 30 seconds, and eleven
// agents at this rate stay below that. What needs more (a package
// installation through proxy URLs) sets its own rate.
const DefaultMaxRequestsPerMinute = 300

// maximumRequestsPerMinute is the highest rate accepted.
const maximumRequestsPerMinute = 1000000

// AllowsSource reports whether the agent may connect from address.
func (agent *Agent) AllowsSource(address netip.Addr) bool {
	if len(agent.Sources) == 0 {
		return true
	}
	address = address.Unmap()
	for _, source := range agent.Sources {
		if source.Contains(address) {
			return true
		}
	}
	return false
}

// Egress holds the CONNECT pass-through policy.
type Egress struct {
	DefaultAllow bool
	// Allow and Deny apply to every agent.
	Allow []HostPort
	Deny  []HostPort
	// Agents holds the lists of single agents, which apply in addition to
	// the shared ones (lookup only, never iterated).
	Agents map[string]AgentEgress
}

// AgentEgress holds the egress lists of one agent.
type AgentEgress struct {
	Allow []HostPort
	Deny  []HostPort
}

// HostPort is a host pattern with a port.
type HostPort struct {
	Host hostmatch.Pattern
	Port int
}

func (hostPort HostPort) String() string {
	return hostPort.Host.String() + ":" + strconv.Itoa(hostPort.Port)
}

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
	// AllowEncodedSlash lets "*" in paths match %2F/%5C (PathPattern).
	AllowEncodedSlash bool
	// ForwardCredentials lists the client credentials that pass although
	// the rule injects a secret.
	ForwardCredentials ForwardCredentials
	// WebSocket allows a request of the rule to become a WebSocket. After
	// the upgrade the proxy passes bytes through without reading them, so
	// nothing is scanned for secrets; a rule has to ask for that.
	WebSocket bool
	agentSet  map[string]bool
}

// ForwardCredentials are the exceptions of a rule that injects a secret:
// such a rule drops credentials the client adds itself (request headers
// like Authorization and Cookie, query parameters like access_token) and
// cookies the upstream sets, except the ones listed here.
type ForwardCredentials struct {
	Headers   []string // canonical request header names
	Query     []string // query parameter names, lower case
	SetCookie bool     // Set-Cookie of the upstream reaches the agent
}

// AllowsAgent reports whether the agent may use the rule.
func (rule *Rule) AllowsAgent(name string) bool { return rule.agentSet[name] }

// UsesSecret reports whether the rule injects at least one secret.
func (rule *Rule) UsesSecret() bool { return len(rule.Secrets) > 0 }

// Target is a rule target: scheme, host pattern, port.
type Target struct {
	Scheme string // https, http, wss, ws
	Host   hostmatch.Pattern
	Port   int
}

func (ruleTarget Target) String() string {
	return ruleTarget.Scheme + "://" + ruleTarget.Host.String() + ":" + strconv.Itoa(ruleTarget.Port)
}

// schemeClass groups schemes that share a target: https covers wss.
func schemeClass(scheme string) string {
	if scheme == "https" || scheme == "wss" {
		return "tls"
	}
	return "plain"
}

// allowsScheme reports whether a request scheme fits the target scheme.
func (ruleTarget Target) allowsScheme(requestScheme string) bool {
	switch ruleTarget.Scheme {
	case "https":
		return requestScheme == "https" || requestScheme == "wss"
	case "http":
		return requestScheme == "http" || requestScheme == "ws"
	default:
		return requestScheme == ruleTarget.Scheme
	}
}

// InjectKind is where a value is injected.
type InjectKind int

// Injection kinds.
const (
	InjectHeader InjectKind = iota
	InjectQuery
	InjectWebSocketSubprotocol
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
func (template Template) Secrets() []*secret.Value {
	var secrets []*secret.Value
	for _, part := range template.Parts {
		if part.Secret != nil {
			secrets = append(secrets, part.Secret)
		}
	}
	return secrets
}

// Grant allows methods on a path pattern.
type Grant struct {
	Methods   []string // sorted; empty with AnyMethod
	AnyMethod bool
	Path      PathPattern
}

// AllowsMethod reports whether the method is granted.
func (grant Grant) AllowsMethod(method string) bool {
	return grant.AnyMethod || slices.Contains(grant.Methods, method)
}

// PathPattern is a parsed pattern over path segments: the paths of a grant
// and, without Prefix, the repositories of a git rule ("org/*").
type PathPattern struct {
	Text     string
	Segments []string // decoded
	// Wildcards marks the segments written as a bare "*": they match one
	// non-empty segment. "%2A" is a literal asterisk.
	Wildcards []bool
	Prefix    bool // trailing "/": matches deeper paths
	// EncodedSlash lets "*" match a segment with an encoded slash or
	// backslash (%2F, %5C), as GitLab uses for project paths. Without it
	// such a segment never matches "*": an upstream that decodes the path
	// would route it as several segments.
	EncodedSlash bool
}

func (pattern PathPattern) wildcard(index int) bool {
	return index < len(pattern.Wildcards) && pattern.Wildcards[index]
}

// Match matches decoded request segments.
func (pattern PathPattern) Match(requestSegments []string) bool {
	if pattern.Prefix {
		if len(requestSegments) <= len(pattern.Segments) {
			return false
		}
	} else if len(requestSegments) != len(pattern.Segments) {
		return false
	}
	for index, patternSegment := range pattern.Segments {
		requestSegment := requestSegments[index]
		if pattern.wildcard(index) {
			if requestSegment == "" || !pattern.EncodedSlash && strings.ContainsAny(requestSegment, "/\\") {
				return false
			}
		} else if requestSegment != patternSegment {
			return false
		}
	}
	return true
}

// pathSpecificity ranks the patterns that match one request: more
// segments first, then more literal segments, then exact (1) before prefix
// (0).
type pathSpecificity [3]int

func (pattern PathPattern) specificity() pathSpecificity {
	literals, exact := 0, 0
	for index := range pattern.Segments {
		if !pattern.wildcard(index) {
			literals++
		}
	}
	if !pattern.Prefix {
		exact = 1
	}
	return pathSpecificity{len(pattern.Segments), literals, exact}
}

// ties reports whether other is equally specific and one request can
// match both patterns: Match refuses such a request as rule_conflict, so
// loading refuses the configuration.
func (pattern PathPattern) ties(other PathPattern) bool {
	if pattern.specificity() != other.specificity() {
		return false
	}
	for index := range pattern.Segments {
		ownWildcard, otherWildcard := pattern.wildcard(index), other.wildcard(index)
		switch {
		case !ownWildcard && !otherWildcard:
			if pattern.Segments[index] != other.Segments[index] {
				return false
			}
		case ownWildcard && !otherWildcard:
			if !pattern.EncodedSlash && strings.ContainsAny(other.Segments[index], "/\\") {
				return false
			}
		case !ownWildcard && otherWildcard:
			if !other.EncodedSlash && strings.ContainsAny(pattern.Segments[index], "/\\") {
				return false
			}
		}
	}
	return true
}

// covers reports whether the pattern matches every path that narrow
// matches.
func (pattern PathPattern) covers(narrow PathPattern) bool {
	count := len(pattern.Segments)
	switch {
	case pattern.Prefix && narrow.Prefix:
		if len(narrow.Segments) < count {
			return false
		}
	case pattern.Prefix:
		if len(narrow.Segments) <= count {
			return false
		}
	case narrow.Prefix || len(narrow.Segments) != count:
		return false
	}
	for index := range count {
		switch {
		case !pattern.wildcard(index):
			if narrow.wildcard(index) || narrow.Segments[index] != pattern.Segments[index] {
				return false
			}
		case pattern.EncodedSlash:
			// "*" takes any segment
		case narrow.wildcard(index):
			if narrow.EncodedSlash {
				return false
			}
		case strings.ContainsAny(narrow.Segments[index], "/\\"):
			return false
		}
	}
	return true
}

// Git holds smart-HTTP permissions.
type Git struct {
	// Repositories are exact patterns over the repository segments: the
	// path before the git suffix, ".git" removed. Those never contain a
	// separator (gitproto.Classify splits at encoded ones too).
	Repositories   []PathPattern
	Fetch          bool
	PushReferences []string // path.Match patterns
	// PushOptions are the push options (git push -o) a push may carry: the
	// exact text, or a text ending in "*" for any rest. Without an entry a
	// push with options is refused.
	PushOptions []string
}

// ServiceHost reports whether any rule targets the host (any port, any
// agent). Such hosts are never reachable through egress.
func (configuration *Config) ServiceHost(host string) bool {
	for _, rule := range configuration.Rules {
		for _, ruleTarget := range rule.Targets {
			if ruleTarget.Host.Match(host) {
				return true
			}
		}
	}
	return false
}

// EgressAllowed applies the egress lists to a CONNECT of the agent (not the
// service-host or SSRF checks): the lists for every agent and the agent's
// own.
func (configuration *Config) EgressAllowed(agent, host string, port int) bool {
	matchesAny := func(list []HostPort) bool {
		for _, hostPort := range list {
			if hostPort.Port == port && hostPort.Host.Match(host) {
				return true
			}
		}
		return false
	}
	own := configuration.Egress.Agents[agent]
	if configuration.Egress.DefaultAllow {
		return !matchesAny(configuration.Egress.Deny) && !matchesAny(own.Deny)
	}
	return matchesAny(configuration.Egress.Allow) || matchesAny(own.Allow)
}
