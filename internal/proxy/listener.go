// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

type ListenerLimits struct {
	// Further connections wait in the kernel's queue.
	Total int
	// Zero means Total. A connection beyond it is reset at once.
	PerSource int
	// Refused is called for every connection reset because of PerSource.
	Refused func(source netip.Addr)
}

// LimitListener is netutil.LimitListener with a limit per source address and
// NetConn, so a tunnel can half-close the plain connection.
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
			// Reset: nothing lingers in the kernel for a client that keeps trying.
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

func (listener *LimitListener) admit(source netip.Addr) bool {
	listener.mutex.Lock()
	defer listener.mutex.Unlock()
	if listener.sources[source] >= listener.limits.PerSource {
		return false
	}
	listener.sources[source]++
	return true
}

// leave forgets sources without a connection: the map stays bounded.
func (listener *LimitListener) leave(source netip.Addr) {
	listener.mutex.Lock()
	defer listener.mutex.Unlock()
	if listener.sources[source] <= 1 {
		delete(listener.sources, source)
		return
	}
	listener.sources[source]--
}

func (listener *LimitListener) Open() int64 { return listener.open.Load() }

func (listener *LimitListener) Close() error {
	closeError := listener.Listener.Close()
	listener.closeOnce.Do(func() { close(listener.done) })
	return closeError
}

// sourceOf: peers without an IP address (not TCP) share the zero address.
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

// SourceAddress returns the IP of "address:port", IPv4 in its plain form.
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
