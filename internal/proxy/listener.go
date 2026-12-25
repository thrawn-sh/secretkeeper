// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"net"
	"sync"
)

// LimitListener accepts at most limit connections at a time, like
// netutil.LimitListener. Its connections expose the plain connection via
// NetConn, so a CONNECT tunnel can half-close it and the kernel can
// splice; netutil's wrapper hides both.
type LimitListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// NewLimitListener wraps listener.
func NewLimitListener(listener net.Listener, limit int) *LimitListener {
	return &LimitListener{Listener: listener, slots: make(chan struct{}, limit), done: make(chan struct{})}
}

func (listener *LimitListener) Accept() (net.Conn, error) {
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
	return &limitedConnection{Conn: connection, release: sync.OnceFunc(func() { <-listener.slots })}, nil
}

func (listener *LimitListener) Close() error {
	closeError := listener.Listener.Close()
	listener.closeOnce.Do(func() { close(listener.done) })
	return closeError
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
