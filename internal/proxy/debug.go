// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"crypto/tls"
	"log/slog"
	"net/http/httptrace"
	"slices"
	"sync"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/logging"
)

// Lines at debug level explain what the proxy did: which rules it looked
// at for a denied request, how a forwarded request got its upstream
// connection, which cookies of an upstream it kept back. They name rules,
// reasons, counts and times; like every other line, never a header value,
// a body or a query value.

// maximumTracedRules bounds the rules named in one security.rule_trace
// line.
const maximumTracedRules = 40

// ruleTrace turns the findings for a denied request into log attributes:
// "rule: reason" for the rules of the agent, the ones for the host of the
// request first.
func ruleTrace(findings []config.Finding) []slog.Attr {
	ordered := slices.Clone(findings)
	slices.SortStableFunc(ordered, func(first, second config.Finding) int {
		return otherHost(first) - otherHost(second)
	})
	rules := make([]string, 0, min(len(ordered), maximumTracedRules))
	for _, finding := range ordered[:min(len(ordered), maximumTracedRules)] {
		rules = append(rules, finding.Rule+": "+finding.Reason)
	}
	attributes := []slog.Attr{slog.Int("checked", len(findings)), slog.Any("rules", rules)}
	if omitted := len(ordered) - len(rules); omitted > 0 {
		attributes = append(attributes, slog.Int("omitted", omitted))
	}
	return attributes
}

// otherHost is 1 for a finding about a rule for another host.
func otherHost(finding config.Finding) int {
	if finding.Reason == config.FindingHost {
		return 1
	}
	return 0
}

// connectionTrace notes how a request got its upstream connection, for the
// line upstream.connection. The hooks for a dial run in goroutines of the
// transport and can fire after the request went out on another connection,
// so the fields are guarded.
type connectionTrace struct {
	mutex                                      sync.Mutex
	reported                                   bool // the line is written once
	obtained, reused                           bool
	idle                                       time.Duration
	resolveStart, connectStart, handshakeStart time.Time
	resolve, connect, handshake                time.Duration
	resolved, connected, secured               bool
}

func (trace *connectionTrace) hooks() *httptrace.ClientTrace {
	guarded := func(change func()) {
		trace.mutex.Lock()
		defer trace.mutex.Unlock()
		change()
	}
	return &httptrace.ClientTrace{
		GotConn: func(information httptrace.GotConnInfo) {
			guarded(func() {
				trace.obtained, trace.reused = true, information.Reused
				if information.WasIdle {
					trace.idle = information.IdleTime
				}
			})
		},
		DNSStart: func(httptrace.DNSStartInfo) { guarded(func() { trace.resolveStart = time.Now() }) },
		DNSDone: func(httptrace.DNSDoneInfo) {
			guarded(func() { trace.resolve, trace.resolved = time.Since(trace.resolveStart), true })
		},
		// Several addresses can be tried, also at the same time: the first
		// start and the first success count.
		ConnectStart: func(string, string) {
			guarded(func() {
				if trace.connectStart.IsZero() {
					trace.connectStart = time.Now()
				}
			})
		},
		ConnectDone: func(_, _ string, connectError error) {
			guarded(func() {
				if connectError == nil && !trace.connected {
					trace.connect, trace.connected = time.Since(trace.connectStart), true
				}
			})
		},
		TLSHandshakeStart: func() { guarded(func() { trace.handshakeStart = time.Now() }) },
		TLSHandshakeDone: func(_ tls.ConnectionState, handshakeError error) {
			guarded(func() {
				if handshakeError == nil {
					trace.handshake, trace.secured = time.Since(trace.handshakeStart), true
				}
			})
		},
	}
}

// attributes returns what is known, the first time it is called: for a
// connection from the pool how long it was idle, for a new one what the
// name lookup, the connection and the TLS handshake took.
func (trace *connectionTrace) attributes() []slog.Attr {
	trace.mutex.Lock()
	defer trace.mutex.Unlock()
	if trace.reported {
		return nil
	}
	trace.reported = true
	if !trace.obtained {
		return []slog.Attr{slog.Bool("connected", false)}
	}
	if trace.reused {
		return []slog.Attr{slog.Bool("reused", true), slog.Int64("idle_ms", trace.idle.Milliseconds())}
	}
	attributes := []slog.Attr{slog.Bool("reused", false)}
	if trace.resolved {
		attributes = append(attributes, slog.Int64("dns_ms", trace.resolve.Milliseconds()))
	}
	if trace.connected {
		attributes = append(attributes, slog.Int64("connect_ms", trace.connect.Milliseconds()))
	}
	if trace.secured {
		attributes = append(attributes, slog.Int64("tls_ms", trace.handshake.Milliseconds()))
	}
	return attributes
}

// reportConnection writes the line upstream.connection for a request that
// was traced; protocol is the HTTP version of the response, empty when
// there was none.
func (server *Server) reportConnection(details *requestDetails, trace *connectionTrace, protocol string) {
	if trace == nil {
		return
	}
	connection := trace.attributes()
	if connection == nil {
		return // reported before: an error after the response headers
	}
	attributes := append(details.attributes(), connection...)
	if protocol != "" {
		attributes = append(attributes, slog.String("protocol", protocol))
	}
	_ = server.logger.Log(logging.Upstream, slog.LevelDebug, "upstream.connection", "how the request reached the upstream", attributes...)
}

// reportDroppedCookies writes the line security.cookie_dropped: a rule that
// injects a secret kept back cookies the upstream wanted to set. That is
// what the rule is for, so it is no warning; the line is for the question
// why a login through the proxy does not last.
func (server *Server) reportDroppedCookies(details *requestDetails, count int) {
	if count > 0 {
		_ = server.logger.Log(logging.Security, slog.LevelDebug, "security.cookie_dropped", "cookies of the upstream not passed on, the rule injects a secret",
			append(details.attributes(), slog.Int("count", count))...)
	}
}
