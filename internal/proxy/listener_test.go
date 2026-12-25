// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

// acceptAll accepts connections of listener in the background and hands
// them out; they stay open until the test closes them.
func acceptAll(test *testing.T, listener net.Listener) <-chan net.Conn {
	test.Helper()
	accepted := make(chan net.Conn, 16)
	go func() {
		defer close(accepted)
		for {
			connection, acceptError := listener.Accept()
			if acceptError != nil {
				return
			}
			accepted <- connection
		}
	}()
	return accepted
}

func dialFrom(test *testing.T, local string, listener net.Listener) (net.Conn, error) {
	test.Helper()
	dialer := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	connection, dialError := dialer.DialContext(test.Context(), "tcp", listener.Addr().String())
	if dialError == nil {
		test.Cleanup(func() { _ = connection.Close() })
	}
	return connection, dialError
}

// reset reports whether the peer closed connection without sending a byte.
func reset(connection net.Conn) bool {
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, readError := connection.Read(make([]byte, 1))
	return readError != nil && !errors.Is(readError, os.ErrDeadlineExceeded)
}

func TestLimitListenerPerSource(test *testing.T) {
	var listenConfiguration net.ListenConfig
	plain, listenError := listenConfiguration.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	var refusedMutex sync.Mutex
	var refused []netip.Addr
	listener := NewLimitListener(plain, ListenerLimits{Total: 8, PerSource: 2, Refused: func(source netip.Addr) {
		refusedMutex.Lock()
		defer refusedMutex.Unlock()
		refused = append(refused, source)
	}})
	test.Cleanup(func() { _ = listener.Close() })
	accepted := acceptAll(test, listener)

	var held []net.Conn
	for range 2 {
		if _, dialError := dialFrom(test, "127.0.0.1", listener); dialError != nil {
			test.Fatal(dialError)
		}
		held = append(held, <-accepted)
	}
	if listener.Open() != 2 {
		test.Fatalf("open connections: %d, want 2", listener.Open())
	}

	// The third connection of the same source is reset, and reported.
	third, dialError := dialFrom(test, "127.0.0.1", listener)
	if dialError == nil && !reset(third) {
		test.Fatal("a third connection from one source stayed open")
	}
	waitFor(test, func() bool {
		refusedMutex.Lock()
		defer refusedMutex.Unlock()
		return len(refused) == 1 && refused[0] == netip.MustParseAddr("127.0.0.1")
	})
	if listener.Open() != 2 {
		test.Errorf("open connections after a refusal: %d, want 2", listener.Open())
	}

	// Another source still gets in: one client cannot take every slot.
	if _, otherError := dialFrom(test, "127.0.0.2", listener); otherError != nil {
		test.Logf("no second loopback address here, other source not tested: %v", otherError)
	} else {
		select {
		case connection := <-accepted:
			if sourceOf(connection.RemoteAddr()) != netip.MustParseAddr("127.0.0.2") {
				test.Errorf("accepted %v, want the other source", connection.RemoteAddr())
			}
			_ = connection.Close()
		case <-time.After(2 * time.Second):
			test.Fatal("another source was not accepted while the first one is at its limit")
		}
	}

	// A closed connection frees the share; closing twice frees it once.
	_ = held[0].Close()
	_ = held[0].Close()
	if _, dialError = dialFrom(test, "127.0.0.1", listener); dialError != nil {
		test.Fatal(dialError)
	}
	select {
	case connection := <-accepted:
		held[0] = connection
	case <-time.After(2 * time.Second):
		test.Fatal("no connection accepted after one was closed")
	}
	for _, connection := range held {
		_ = connection.Close()
	}
	waitFor(test, func() bool { return listener.Open() == 0 })
	listener.mutex.Lock()
	defer listener.mutex.Unlock()
	if len(listener.sources) != 0 {
		test.Errorf("sources left behind: %v", listener.sources)
	}
}

func TestLimitListenerTotal(test *testing.T) {
	var listenConfiguration net.ListenConfig
	plain, listenError := listenConfiguration.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	// PerSource above Total is the total.
	listener := NewLimitListener(plain, ListenerLimits{Total: 1, PerSource: 5})
	test.Cleanup(func() { _ = listener.Close() })
	accepted := acceptAll(test, listener)

	if _, dialError := dialFrom(test, "127.0.0.1", listener); dialError != nil {
		test.Fatal(dialError)
	}
	first := <-accepted
	// The second one waits in the kernel's queue: connected, not accepted.
	if _, dialError := dialFrom(test, "127.0.0.1", listener); dialError != nil {
		test.Fatal(dialError)
	}
	select {
	case <-accepted:
		test.Fatal("a second connection was accepted beyond the total")
	case <-time.After(100 * time.Millisecond):
	}
	_ = first.Close()
	select {
	case second := <-accepted:
		_ = second.Close()
	case <-time.After(2 * time.Second):
		test.Fatal("the waiting connection was not accepted after the first one closed")
	}
}

func TestSourceAddress(test *testing.T) {
	for remoteAddress, want := range map[string]string{
		"10.89.1.10:40000":         "10.89.1.10",
		"[::ffff:10.89.1.10]:4000": "10.89.1.10",
		"[fd00::5]:443":            "fd00::5",
	} {
		if source, valid := SourceAddress(remoteAddress); !valid || source.String() != want {
			test.Errorf("%s: %v %v, want %s", remoteAddress, source, valid, want)
		}
	}
	for _, remoteAddress := range []string{"", "10.89.1.10", "@", "host:80"} {
		if source, valid := SourceAddress(remoteAddress); valid || source.IsValid() {
			test.Errorf("%q: accepted as %v", remoteAddress, source)
		}
	}
	if source := sourceOf(&net.UnixAddr{Name: "/run/socket", Net: "unix"}); source.IsValid() {
		test.Errorf("a peer without an IP address: %v", source)
	}
}
