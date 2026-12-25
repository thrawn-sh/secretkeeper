// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/metrics"
)

// SSRFError is returned when a resolved address is not allowed.
type SSRFError struct{}

func (*SSRFError) Error() string { return "target address not allowed" }

// blockedPrefixes are special-purpose ranges not covered by the netip
// predicates, including translation ranges that could reach IPv4 inside.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("::/96"), // IPv4-compatible (deprecated)
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// Blocked reports whether an address is private or special without an
// explicit allowance.
func Blocked(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// ownAddresses returns the addresses of the local interfaces.
func ownAddresses() []netip.Addr {
	interfaceAddresses, interfaceError := net.InterfaceAddrs()
	if interfaceError != nil {
		return nil
	}
	var addresses []netip.Addr
	for _, interfaceAddress := range interfaceAddresses {
		if prefix, parseError := netip.ParsePrefix(interfaceAddress.String()); parseError == nil {
			addresses = append(addresses, prefix.Addr().Unmap())
		}
	}
	return addresses
}

// control checks every address the dialer connects to, after DNS
// resolution, so DNS rebinding cannot bypass the check.
func control(allowed []netip.Prefix, localAddresses []netip.Addr) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		addressAndPort, parseError := netip.ParseAddrPort(address)
		if parseError != nil {
			return &SSRFError{}
		}
		resolved := addressAndPort.Addr().Unmap()
		// The proxy's own addresses come first: a broad private_cidrs
		// entry must not open the proxy itself (health port) to a rule.
		// Loopback is excluded here; it is blocked below unless a rule
		// names it explicitly.
		for _, ownAddress := range localAddresses {
			if ownAddress == resolved && !resolved.IsLoopback() {
				return &SSRFError{}
			}
		}
		for _, prefix := range allowed {
			if prefix.Contains(resolved) {
				return nil
			}
		}
		if Blocked(resolved) {
			return &SSRFError{}
		}
		return nil
	}
}

// Timeouts for upstream connections.
const (
	dialTimeout           = 10 * time.Second
	tlsTimeout            = 10 * time.Second
	responseHeaderTimeout = 15 * time.Minute // LLM requests without streaming are slow
	// A stream has no total timeout. An upstream that stays silent in the
	// middle of a body for as long as it may take for the header is gone.
	responseIdleTimeout   = responseHeaderTimeout
	idleConnectionTimeout = 90 * time.Second
)

func newDialer(allowed []netip.Prefix, localAddresses []netip.Addr) *net.Dialer {
	return &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: control(allowed, localAddresses)}
}

// countedConnection is a connection to an upstream; the metrics count it
// while it is open.
type countedConnection struct {
	net.Conn
	registry *metrics.Registry
	closed   atomic.Bool
}

func (connection *countedConnection) Close() error {
	if connection.closed.CompareAndSwap(false, true) {
		connection.registry.UpstreamConnections.Add(-1)
	}
	return connection.Conn.Close()
}

// countingDial returns dial with every connection it opens counted.
func countingDial(dial func(context.Context, string, string) (net.Conn, error), registry *metrics.Registry) func(context.Context, string, string) (net.Conn, error) {
	return func(dialContext context.Context, network, address string) (net.Conn, error) {
		connection, dialError := dial(dialContext, network, address)
		if dialError != nil {
			return nil, dialError
		}
		registry.Increment("secretkeeper_upstream_connections_opened_total")
		registry.UpstreamConnections.Add(1)
		return &countedConnection{Conn: connection, registry: registry}, nil
	}
}

// newTransport returns the pooled transport of one rule. Pools are never
// shared between rules, so TLS settings and address allowances never mix.
func newTransport(rule *config.Rule, localAddresses []netip.Addr, roots *x509.CertPool, registry *metrics.Registry) *http.Transport {
	if rule.RootCAs != nil {
		roots = rule.RootCAs
	}
	return &http.Transport{
		Proxy:             nil, // never an environment proxy
		DialContext:       countingDial(newDialer(rule.PrivateCIDRs, localAddresses).DialContext, registry),
		ForceAttemptHTTP2: true,
		// The session cache spares a full handshake after the pool timed out.
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ClientSessionCache: tls.NewLRUClientSessionCache(64)},
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       idleConnectionTimeout,
		MaxIdleConnsPerHost:   32,
		DisableCompression:    true,
	}
}
