// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

// ListenerLimits bounds the connections of a LimitListener.
type ListenerLimits struct {
	// Total is the number of connections open at the same time. Further
	// ones wait in the kernel's queue until one closes.
	Total int
	// PerSource is how many of them may come from one source address;
	// zero means Total. A connection beyond it is reset at once, so that
	// one client cannot take every slot without ever sending a token.
	PerSource int
	// Refused is called for every connection reset because of PerSource.
	Refused func(source netip.Addr)
}

// LimitListener accepts a bounded number of connections at a time, like
// netutil.LimitListener, and of those a bounded number per source
// address. Its connections expose the plain connection via NetConn, so a
// CONNECT tunnel can half-close it and the kernel can splice; netutil's
// wrapper hides both.
type LimitListener struct {
	net.Listener
	limits    ListenerLimits
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	open      atomic.Int64
	mutex     sync.Mutex
	sources   map[netip.Addr]int // open connections by source address
}

// NewLimitListener wraps listener.
func NewLimitListener(listener net.Listener, limits ListenerLimits) *LimitListener {
	limits.Total = max(limits.Total, 1)
	if limits.PerSource < 1 || limits.PerSource > limits.Total {
		limits.PerSource = limits.Total
	}
	return &LimitListener{
		Listener: listener, limits: limits,
		slots: make(chan struct{}, limits.Total), done: make(chan struct{}), sources: map[netip.Addr]int{},
	}
}

func (listener *LimitListener) Accept() (net.Conn, error) {
	for {
		select {
		case listener.slots <- struct{}{}:
		case <-listener.done:
			return nil, net.ErrClosed
		}
		connection, acceptError := listener.Listener.Accept()
		if acceptError != nil {
			<-listener.slots
			return nil, acceptError
		}
		source := sourceOf(connection.RemoteAddr())
		if !listener.admit(source) {
			// Reset instead of a normal close: nothing lingers in the
			// kernel for a client that keeps trying.
			if socket, isSocket := connection.(*net.TCPConn); isSocket {
				_ = socket.SetLinger(0)
			}
			_ = connection.Close()
			<-listener.slots
			if listener.limits.Refused != nil {
				listener.limits.Refused(source)
			}
			continue
		}
		listener.open.Add(1)
		return &limitedConnection{Conn: connection, release: sync.OnceFunc(func() {
			listener.leave(source)
			listener.open.Add(-1)
			<-listener.slots
		})}, nil
	}
}

// admit counts one more connection from source, unless the source has its
// share already.
func (listener *LimitListener) admit(source netip.Addr) bool {
	listener.mutex.Lock()
	defer listener.mutex.Unlock()
	if listener.sources[source] >= listener.limits.PerSource {
		return false
	}
	listener.sources[source]++
	return true
}

// leave ends one connection of source. Sources without a connection are
// forgotten, so the map never holds more entries than connections.
func (listener *LimitListener) leave(source netip.Addr) {
	listener.mutex.Lock()
	defer listener.mutex.Unlock()
	if listener.sources[source] <= 1 {
		delete(listener.sources, source)
		return
	}
	listener.sources[source]--
}

// Open returns the number of open connections.
func (listener *LimitListener) Open() int64 { return listener.open.Load() }

func (listener *LimitListener) Close() error {
	closeError := listener.Listener.Close()
	listener.closeOnce.Do(func() { close(listener.done) })
	return closeError
}

// sourceOf returns the IP address of a connection's peer, without the
// port. Peers without one (not TCP) share the zero address.
func sourceOf(remote net.Addr) netip.Addr {
	if address, isSocketAddress := remote.(*net.TCPAddr); isSocketAddress {
		return address.AddrPort().Addr().Unmap()
	}
	if remote == nil {
		return netip.Addr{}
	}
	source, _ := SourceAddress(remote.String())
	return source
}

// SourceAddress returns the IP address in the RemoteAddr of a request
// ("address:port"), IPv4 in its plain form.
func SourceAddress(remoteAddress string) (netip.Addr, bool) {
	remote, parseError := netip.ParseAddrPort(remoteAddress)
	if parseError != nil {
		return netip.Addr{}, false
	}
	return remote.Addr().Unmap(), true
}

// limitedConnection frees its slot on Close.
type limitedConnection struct {
	net.Conn
	release func()
}

func (connection *limitedConnection) Close() error {
	closeError := connection.Conn.Close()
	connection.release()
	return closeError
}

// NetConn returns the plain connection (same name as tls.Conn.NetConn).
func (connection *limitedConnection) NetConn() net.Conn { return connection.Conn }
