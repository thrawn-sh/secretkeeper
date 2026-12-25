// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// connectionTracker knows the hijacked connections (tunnels, WebSockets)
// and the running handlers. http.Server.Shutdown neither waits for nor
// closes hijacked connections; Server.Shutdown does both, so every
// request still writes its access line.
type connectionTracker struct {
	mutex    sync.Mutex
	open     map[net.Conn]struct{}
	closing  bool
	handlers atomic.Int64
}

// track registers connections; false when shutting down (the caller
// closes them).
func (tracker *connectionTracker) track(connections ...net.Conn) bool {
	tracker.mutex.Lock()
	defer tracker.mutex.Unlock()
	if tracker.closing {
		return false
	}
	if tracker.open == nil {
		tracker.open = map[net.Conn]struct{}{}
	}
	for _, connection := range connections {
		tracker.open[connection] = struct{}{}
	}
	return true
}

func (tracker *connectionTracker) untrack(connections ...net.Conn) {
	tracker.mutex.Lock()
	defer tracker.mutex.Unlock()
	for _, connection := range connections {
		delete(tracker.open, connection)
	}
}

// closeAll closes every tracked connection and refuses new ones.
func (tracker *connectionTracker) closeAll() {
	tracker.mutex.Lock()
	defer tracker.mutex.Unlock()
	tracker.closing = true
	for connection := range tracker.open {
		_ = connection.Close()
	}
}

// Shutdown closes tunnels and WebSockets and waits until every handler
// has returned (and logged), or until shutdownContext ends. Call it after
// http.Server.Shutdown and Close, which stop new requests and cut plain
// streams.
func (server *Server) Shutdown(shutdownContext context.Context) error {
	server.connections.closeAll()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for server.connections.handlers.Load() > 0 {
		select {
		case <-shutdownContext.Done():
			return shutdownContext.Err()
		case <-ticker.C:
		}
	}
	return nil
}
