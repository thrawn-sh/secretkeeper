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

// Config is a validated configuration, immutable once loaded.
type Config struct {
	Listen  Listen
	Log     Log
	Agents  []*Agent // sorted by name
	Egress  Egress
	Rules   []*Rule         // in file order
	Secrets []*secret.Value // all loaded secrets, sorted by name
	// Variables that held "env:" secrets; serve removes them from its environment.
	SecretEnvironment []string
	Warnings          []string          // non-fatal findings, logged at load
	agentsByName      map[string]*Agent // for the loader's lookups, never iterated
}

// An empty Health disables the health port.
type Listen struct {
	Proxy  string
	Health string
	// Open requests, streams, tunnels and idle keep-alive connections.
	MaxConnections          int
	MaxConnectionsPerSource int
	// How long open requests may finish after a stop signal.
	Shutdown time.Duration
	// How long an upstream may be silent, before the header and within a body.
	ResponseIdle time.Duration
	// How long a tunnel or WebSocket may be without traffic in either direction.
	TunnelIdle time.Duration
	// SHA-256 of the /metrics token; without one only loopback gets metrics.
	MetricsTokenHash    [32]byte
	HasMetricsTokenHash bool
}

// By default one source address may hold a quarter of the connections.
const (
	DefaultMaxConnections  = 1024
	maximumConnections     = 1000000
	sourceShare            = 4
	DefaultShutdownSeconds = 10
	maximumShutdownSeconds = 3600
	// An LLM request without streaming is silent until the answer is complete.
	DefaultResponseIdleSeconds = 900
	DefaultTunnelIdleSeconds   = 300
	maximumIdleSeconds         = 86400
)

// Log holds the logging defaults from the file (environment wins).
type Log struct {
	Level  string
	Format string
}

type Agent struct {
	Name      string
	TokenHash [32]byte
	Sources   []netip.Prefix // empty: any source
	// Open requests, streams and tunnels.
	MaxConcurrentRequests int
	// This many at once, refilled evenly.
	MaxRequestsPerMinute int
}

const DefaultMaxConcurrentRequests = 64

const maximumConcurrentRequests = 10000

// Keeps the audit log whole: journald drops beyond 10000 lines in 30 seconds,
// and eleven agents at this rate stay below that.
const DefaultMaxRequestsPerMinute = 300

const maximumRequestsPerMinute = 1000000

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
	// PrivateCIDRs lift the private-address block for tunnels; the lists still apply.
	PrivateCIDRs []netip.Prefix
	// Per agent, in addition to the shared lists (lookup only, never iterated).
	Agents map[string]AgentEgress
}

type AgentEgress struct {
	Allow        []HostPort
	Deny         []HostPort
	PrivateCIDRs []netip.Prefix
}

// EgressPrivateCIDRs are the private networks the agent may tunnel to.
func (configuration *Config) EgressPrivateCIDRs(agent string) []netip.Prefix {
	return append(slices.Clip(configuration.Egress.PrivateCIDRs), configuration.Egress.Agents[agent].PrivateCIDRs...)
}

// anyPort is the port of a deny entry written without one.
const anyPort = 0

type HostPort struct {
	Host hostmatch.Pattern
	Port int
}

func (hostPort HostPort) String() string {
	if hostPort.Port == anyPort {
		return hostPort.Host.String()
	}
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
	// Client credentials that pass although the rule injects a secret.
	ForwardCredentials ForwardCredentials
	// A WebSocket is not scanned for secrets, so a rule has to ask for it.
	WebSocket bool
	agentSet  map[string]bool
}

// ForwardCredentials are the exceptions from what a rule with a secret drops.
type ForwardCredentials struct {
	Headers   []string // canonical request header names
	Query     []string // query parameter names, lower case
	SetCookie bool     // Set-Cookie of the upstream reaches the agent
}

func (rule *Rule) AllowsAgent(name string) bool { return rule.agentSet[name] }

func (rule *Rule) UsesSecret() bool { return len(rule.Secrets) > 0 }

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

const (
	InjectHeader InjectKind = iota
	InjectQuery
	InjectWebSocketSubprotocol
	InjectBasic
)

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

func (grant Grant) AllowsMethod(method string) bool {
	return grant.AnyMethod || slices.Contains(grant.Methods, method)
}

// PathPattern matches path segments, or without Prefix a git repository.
type PathPattern struct {
	Text     string
	Segments []string // decoded
	// A bare "*" matches one non-empty segment; "%2A" is a literal asterisk.
	Wildcards []bool
	Prefix    bool // trailing "/": matches deeper paths
	// Lets "*" match a segment with %2F or %5C, which an upstream may split.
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

// pathSpecificity: more segments, then more literal ones, then exact over prefix.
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

// ties reports whether one request can match both patterns equally well.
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

// covers reports whether the pattern matches every path narrow matches.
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
	// Exact patterns over the path before the git suffix, ".git" removed.
	Repositories   []PathPattern
	Fetch          bool
	PushReferences []string // path.Match patterns
	// Exact text, or a prefix ending in "*"; empty refuses every push option.
	PushOptions []string
}

// EgressAllowed applies the lists only, not the service-host and SSRF checks.
func (configuration *Config) EgressAllowed(agent, host string, port int) bool {
	matchesAny := func(list []HostPort) bool {
		for _, hostPort := range list {
			if (hostPort.Port == port || hostPort.Port == anyPort) && hostPort.Host.Match(host) {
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
