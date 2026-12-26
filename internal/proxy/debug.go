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

// Debug lines name rules, reasons, counts and times, never values.

// maximumTracedRules bounds the rules named in one security.rule_trace line.
const maximumTracedRules = 40

// ruleTrace lists "rule: reason", the rules for the request's host first.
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

// connectionTrace is guarded: dial hooks run in goroutines of the transport.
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
		// Several addresses may be tried: the first start and first success count.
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

// attributes returns what is known, the first time it is called.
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

// reportConnection logs upstream.connection; protocol is "" without a response.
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

// No warning: it answers why a login through the proxy does not last.
func (server *Server) reportDroppedCookies(details *requestDetails, count int) {
	if count > 0 {
		_ = server.logger.Log(logging.Security, slog.LevelDebug, "security.cookie_dropped", "cookies of the upstream not passed on, the rule injects a secret",
			append(details.attributes(), slog.Int("count", count))...)
	}
}
