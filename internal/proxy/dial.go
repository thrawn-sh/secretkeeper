// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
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
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// Blocked reports whether an address is private or special without an
// explicit allowance.
func Blocked(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ownAddrs returns the addresses of the local interfaces.
func ownAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// control checks every address the dialer connects to, after DNS
// resolution, so DNS rebinding cannot bypass the check.
func control(allowed []netip.Prefix, own []netip.Addr) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return &SSRFError{}
		}
		ip := ap.Addr().Unmap()
		for _, p := range allowed {
			if p.Contains(ip) {
				return nil
			}
		}
		if Blocked(ip) {
			return &SSRFError{}
		}
		for _, o := range own {
			if o == ip {
				return &SSRFError{}
			}
		}
		return nil
	}
}

// Timeouts for upstream connections.
const (
	dialTimeout           = 10 * time.Second
	tlsTimeout            = 10 * time.Second
	responseHeaderTimeout = 15 * time.Minute // LLM requests without streaming are slow
	idleConnTimeout       = 90 * time.Second
)

func newDialer(allowed []netip.Prefix, own []netip.Addr) *net.Dialer {
	return &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: control(allowed, own)}
}

// newTransport returns the pooled transport of one rule. Pools are never
// shared between rules, so TLS settings and address allowances never mix.
func newTransport(r *config.Rule, own []netip.Addr, roots *x509.CertPool) *http.Transport {
	if r.RootCAs != nil {
		roots = r.RootCAs
	}
	return &http.Transport{
		Proxy:                 nil, // never an environment proxy
		DialContext:           newDialer(r.PrivateCIDRs, own).DialContext,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
		IdleConnTimeout:       idleConnTimeout,
		MaxIdleConnsPerHost:   32,
		DisableCompression:    true,
	}
}
