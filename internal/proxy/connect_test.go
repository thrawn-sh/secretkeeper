// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureConnection records what a TLS client writes; reads return EOF.
type captureConnection struct {
	written bytes.Buffer
}

func (connection *captureConnection) Read([]byte) (int, error) { return 0, io.EOF }
func (connection *captureConnection) Write(data []byte) (int, error) {
	return connection.written.Write(data)
}
func (connection *captureConnection) Close() error                     { return nil }
func (connection *captureConnection) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (connection *captureConnection) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (connection *captureConnection) SetDeadline(time.Time) error      { return nil }
func (connection *captureConnection) SetReadDeadline(time.Time) error  { return nil }
func (connection *captureConnection) SetWriteDeadline(time.Time) error { return nil }

// clientHelloBytes returns the ClientHello the Go TLS client sends.
func clientHelloBytes(test *testing.T, configuration *tls.Config) []byte {
	test.Helper()
	connection := &captureConnection{}
	_ = tls.Client(connection, configuration).HandshakeContext(test.Context())
	if connection.written.Len() == 0 {
		test.Fatal("no client hello written")
	}
	return connection.written.Bytes()
}

// echConfigList builds an ECHConfigList with publicName as the outer name.
func echConfigList(test *testing.T, publicName string) []byte {
	test.Helper()
	privateKey, keyError := ecdh.X25519().GenerateKey(rand.Reader)
	if keyError != nil {
		test.Fatal(keyError)
	}
	publicKey := privateKey.PublicKey().Bytes()
	var contents []byte
	contents = append(contents, 1)                             // config_id
	contents = binary.BigEndian.AppendUint16(contents, 0x0020) // KEM DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(publicKey)))
	contents = append(contents, publicKey...)
	contents = binary.BigEndian.AppendUint16(contents, 4)      // cipher suites length
	contents = binary.BigEndian.AppendUint16(contents, 0x0001) // HKDF-SHA256
	contents = binary.BigEndian.AppendUint16(contents, 0x0001) // AES-128-GCM
	contents = append(contents, 0)                             // maximum_name_length
	contents = append(contents, byte(len(publicName)))
	contents = append(contents, publicName...)
	contents = binary.BigEndian.AppendUint16(contents, 0) // no extensions
	var configuration []byte
	configuration = binary.BigEndian.AppendUint16(configuration, extensionEncryptedClientHello)
	configuration = binary.BigEndian.AppendUint16(configuration, uint16(len(contents)))
	configuration = append(configuration, contents...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(configuration))), configuration...)
}

// splitRecord cuts a single-record ClientHello into two records.
func splitRecord(test *testing.T, record []byte) []byte {
	test.Helper()
	if len(record) < 10 || record[0] != 22 || int(binary.BigEndian.Uint16(record[3:5])) != len(record)-5 {
		test.Fatalf("not a single handshake record: %d bytes", len(record))
	}
	payload := record[5:]
	half := len(payload) / 2
	var split []byte
	for _, part := range [][]byte{payload[:half], payload[half:]} {
		split = append(split, record[0], record[1], record[2])
		split = binary.BigEndian.AppendUint16(split, uint16(len(part)))
		split = append(split, part...)
	}
	return split
}

func TestReadClientHello(test *testing.T) {
	testCases := []struct {
		name        string
		data        func(test *testing.T) []byte
		host        string
		reason      string
		serverName  string
		encrypted   bool
		wantAllRead bool
	}{
		{name: "matching server name", host: "api.example.com", serverName: "api.example.com",
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "api.example.com", MinVersion: tls.VersionTLS12})
			}},
		{name: "server name normalized", host: "api.example.com", serverName: "api.example.com",
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "API.Example.COM", MinVersion: tls.VersionTLS12})
			}},
		{name: "other server name", host: "api.example.com", serverName: "evil.example.net", reason: reasonSNIMismatch,
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "evil.example.net", MinVersion: tls.VersionTLS12})
			}},
		{name: "no server name for a host", host: "api.example.com", reason: reasonSNIMismatch,
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
			}},
		{name: "IP target without server name", host: "192.0.2.10",
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "192.0.2.10", MinVersion: tls.VersionTLS12}) // Go sends no SNI for IPs
			}},
		{name: "IP target with a server name", host: "192.0.2.10", serverName: "evil.example.net", reason: reasonSNIMismatch,
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "evil.example.net", MinVersion: tls.VersionTLS12})
			}},
		{name: "old TLS version", host: "api.example.com", serverName: "api.example.com",
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "api.example.com", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10})
			}},
		{name: "split across records", host: "api.example.com", serverName: "api.example.com",
			data: func(test *testing.T) []byte {
				return splitRecord(test, clientHelloBytes(test, &tls.Config{ServerName: "api.example.com", MinVersion: tls.VersionTLS12}))
			}},
		{name: "encrypted client hello", host: "secret.example.org", serverName: "public.example.net", encrypted: true, reason: reasonECH,
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "secret.example.org", MinVersion: tls.VersionTLS13,
					EncryptedClientHelloConfigList: echConfigList(test, "public.example.net")})
			}},
		{name: "encrypted client hello extension with the CONNECT host", host: "public.example.net", serverName: "public.example.net", encrypted: true,
			data: func(test *testing.T) []byte {
				return clientHelloBytes(test, &tls.Config{ServerName: "secret.example.org", MinVersion: tls.VersionTLS13,
					EncryptedClientHelloConfigList: echConfigList(test, "public.example.net")})
			}},
		{name: "plain HTTP", host: "api.example.com", reason: reasonNotTLS,
			data: func(*testing.T) []byte { return []byte("GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n") }},
		{name: "SSH banner", host: "api.example.com", reason: reasonNotTLS,
			data: func(*testing.T) []byte { return []byte("SSH-2.0-OpenSSH_9.9\r\n") }},
		{name: "empty", host: "api.example.com", reason: reasonNotTLS,
			data: func(*testing.T) []byte { return nil }},
		{name: "server hello instead of client hello", host: "api.example.com", reason: reasonNotTLS,
			data: func(test *testing.T) []byte {
				hello := clientHelloBytes(test, &tls.Config{ServerName: "api.example.com", MinVersion: tls.VersionTLS12})
				hello = bytes.Clone(hello)
				hello[5] = 2 // handshake type server_hello
				return hello
			}},
		{name: "handshake larger than the limit", host: "api.example.com", reason: reasonNotTLS,
			data: func(*testing.T) []byte {
				// 65535 bytes claimed, in full records: more than maxClientHello.
				message := append([]byte{1, 0x00, 0xff, 0xff}, bytes.Repeat([]byte{0}, 0xffff)...)
				var records []byte
				for len(message) > 0 {
					part := message[:min(len(message), 16384)]
					message = message[len(part):]
					records = append(records, 22, 3, 1)
					records = binary.BigEndian.AppendUint16(records, uint16(len(part)))
					records = append(records, part...)
				}
				return records
			}},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			data := testCase.data(test)
			hello, consumed, readError := readClientHello(test.Context(), bytes.NewReader(data))
			reason, _ := checkClientHello(hello, readError, testCase.host)
			if reason != testCase.reason {
				test.Fatalf("reason %q, want %q (error %v)", reason, testCase.reason, readError)
			}
			if len(consumed) > maxClientHello {
				test.Errorf("consumed %d bytes, more than the limit", len(consumed))
			}
			if !bytes.HasPrefix(data, consumed) {
				test.Error("consumed bytes are not the start of the input")
			}
			if reason == reasonNotTLS {
				return
			}
			if !bytes.Equal(consumed, data) {
				test.Errorf("consumed %d of %d bytes", len(consumed), len(data))
			}
			if hello.serverName != testCase.serverName || hello.ech != testCase.encrypted {
				test.Errorf("hello %+v", hello)
			}
		})
	}
}

// recordingUpstream is a TCP server that keeps everything it receives.
type recordingUpstream struct {
	listener net.Listener
	mutex    sync.Mutex
	received bytes.Buffer
	closed   int // connections fully read, guarded by mutex
}

func newRecordingUpstream(test *testing.T) *recordingUpstream {
	test.Helper()
	listener, listenError := (&net.ListenConfig{}).Listen(test.Context(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	upstream := &recordingUpstream{listener: listener}
	test.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, acceptError := listener.Accept()
			if acceptError != nil {
				return
			}
			go func() {
				defer func() { _ = connection.Close() }()
				data, _ := io.ReadAll(connection)
				upstream.mutex.Lock()
				upstream.received.Write(data)
				upstream.closed++
				upstream.mutex.Unlock()
			}()
		}
	}()
	return upstream
}

func (upstream *recordingUpstream) port() string {
	return fmt.Sprint(upstream.listener.Addr().(*net.TCPAddr).Port)
}

func (upstream *recordingUpstream) receivedBytes() []byte {
	upstream.mutex.Lock()
	defer upstream.mutex.Unlock()
	return bytes.Clone(upstream.received.Bytes())
}

// waitClosed waits until the one connection the proxy opened is done.
func (upstream *recordingUpstream) waitClosed(test *testing.T) {
	test.Helper()
	waitFor(test, func() bool {
		upstream.mutex.Lock()
		defer upstream.mutex.Unlock()
		return upstream.closed > 0
	})
}

// openTunnel sends CONNECT and returns the connection after the answer.
func openTunnel(test *testing.T, testHarness *harness, connectTarget string) (net.Conn, *bufio.Reader, int) {
	test.Helper()
	connection, dialError := (&net.Dialer{}).DialContext(test.Context(), "tcp", strings.TrimPrefix(testHarness.proxy.URL, "http://"))
	if dialError != nil {
		test.Fatal(dialError)
	}
	test.Cleanup(func() { _ = connection.Close() })
	_, _ = fmt.Fprintf(connection, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n\r\n", connectTarget, connectTarget, testHarness.tokens["a"])
	reader := bufio.NewReader(connection)
	response, readError := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if readError != nil {
		test.Fatal(readError)
	}
	_ = response.Body.Close()
	return connection, reader, response.StatusCode
}

// tunnel.test (a reserved TLD) gets the loopback address: no DNS needed.
var testHostAddresses = map[string]netip.Addr{"tunnel.test": netip.MustParseAddr("127.0.0.1")}

func egressHarness(test *testing.T, port string, timeout time.Duration) *harness {
	test.Helper()
	yaml := fmt.Sprintf(`egress:
  allow: ["tunnel.test:%s", "127.0.0.1:%s"]
services:
  - name: svc
    agents: [a]
    target: https://svc.example.com:443
    inject: []
    methods: [GET]
    paths: [/]
`, port, port)
	return newHarness(test, yaml, harnessOptions{
		egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		egressHosts:        testHostAddresses,
		clientHelloTimeout: timeout,
	})
}

func TestTunnelClientHello(test *testing.T) {
	testCases := []struct {
		name    string
		target  string // host part of the CONNECT target
		data    func(test *testing.T) []byte
		reason  string
		silence bool // send nothing and keep the connection open
	}{
		{name: "matching server name", target: "tunnel.test", data: func(test *testing.T) []byte {
			return clientHelloBytes(test, &tls.Config{ServerName: "tunnel.test", MinVersion: tls.VersionTLS12})
		}},
		{name: "IP without server name", target: "127.0.0.1", data: func(test *testing.T) []byte {
			return clientHelloBytes(test, &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
		}},
		{name: "other server name", target: "tunnel.test", reason: reasonSNIMismatch, data: func(test *testing.T) []byte {
			return clientHelloBytes(test, &tls.Config{ServerName: "evil.example.net", MinVersion: tls.VersionTLS12})
		}},
		{name: "IP with a server name", target: "127.0.0.1", reason: reasonSNIMismatch, data: func(test *testing.T) []byte {
			return clientHelloBytes(test, &tls.Config{ServerName: "evil.example.net", MinVersion: tls.VersionTLS12})
		}},
		{name: "encrypted client hello", target: "tunnel.test", reason: reasonECH, data: func(test *testing.T) []byte {
			return clientHelloBytes(test, &tls.Config{ServerName: "evil.example.net", MinVersion: tls.VersionTLS13,
				EncryptedClientHelloConfigList: echConfigList(test, "public.example.net")})
		}},
		{name: "plain HTTP", target: "tunnel.test", reason: reasonNotTLS, data: func(*testing.T) []byte {
			return []byte("GET / HTTP/1.1\r\nHost: tunnel.test\r\n\r\n")
		}},
		{name: "silent client", target: "tunnel.test", reason: reasonNotTLS, silence: true},
	}
	for _, testCase := range testCases {
		test.Run(testCase.name, func(test *testing.T) {
			upstream := newRecordingUpstream(test)
			testHarness := egressHarness(test, upstream.port(), 200*time.Millisecond)
			connection, reader, status := openTunnel(test, testHarness, testCase.target+":"+upstream.port())
			if status != http.StatusOK {
				test.Fatalf("CONNECT status %d", status)
			}
			var data []byte
			if !testCase.silence {
				data = testCase.data(test)
				if _, writeError := connection.Write(data); writeError != nil {
					test.Fatal(writeError)
				}
			}
			if testCase.reason == "" {
				// Allowed: the hello and what follows arrive unchanged.
				trailer := []byte("after the hello")
				_, _ = connection.Write(trailer)
				closeWrite(connection)
				_, _ = io.Copy(io.Discard, reader)
				waitFor(test, func() bool { return strings.Contains(testHarness.logs.String(), `"event":"access.tunneled"`) })
				upstream.waitClosed(test)
				if want := append(bytes.Clone(data), trailer...); !bytes.Equal(upstream.receivedBytes(), want) {
					test.Fatalf("upstream received %d bytes, want %d", len(upstream.receivedBytes()), len(want))
				}
				if !strings.Contains(testHarness.logs.String(), fmt.Sprintf(`"bytes_in":%d`, len(data)+len(trailer))) {
					test.Errorf("bytes_in missing: %s", testHarness.logs.String())
				}
				return
			}
			// Refused: the proxy closes the tunnel, the upstream gets nothing.
			_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, readError := io.Copy(io.Discard, reader); readError != nil {
				test.Fatalf("tunnel not closed: %v", readError)
			}
			upstream.waitClosed(test)
			if received := upstream.receivedBytes(); len(received) != 0 {
				test.Fatalf("upstream received %d bytes", len(received))
			}
			logs := testHarness.logs.String()
			if !strings.Contains(logs, `"event":"security.egress_denied"`) || !strings.Contains(logs, `"reason":"`+testCase.reason+`"`) {
				test.Fatalf("logs: %s", logs)
			}
			if strings.Contains(logs, `"event":"access.tunneled"`) {
				test.Fatalf("refused tunnel logged as tunneled: %s", logs)
			}
			if testCase.reason == reasonSNIMismatch && !strings.Contains(logs, `"server_name":"evil.example.net"`) {
				test.Errorf("server name missing: %s", logs)
			}
		})
	}
}

// TestTunnelEndToEnd runs a real TLS connection with SNI through the tunnel.
func TestTunnelEndToEnd(test *testing.T) {
	upstream, _ := tlsUpstream(test, http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(responseWriter, "through the tunnel")
	}), false)
	port := upstreamPort(upstream)
	testHarness := egressHarness(test, port, 0)
	connection, reader, status := openTunnel(test, testHarness, "tunnel.test:"+port)
	if status != http.StatusOK || reader.Buffered() != 0 {
		test.Fatalf("CONNECT status %d", status)
	}
	// The certificate does not name tunnel.test: only the handshake passing counts.
	client := tls.Client(connection, &tls.Config{ServerName: "tunnel.test", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, "https://tunnel.test:"+port+"/", nil)
	if writeError := request.Write(client); writeError != nil {
		test.Fatal(writeError)
	}
	response, readError := http.ReadResponse(bufio.NewReader(client), request)
	if readError != nil {
		test.Fatal(readError)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if string(body) != "through the tunnel" {
		test.Fatalf("body %q", body)
	}
}

func TestConnectTargetValidation(test *testing.T) {
	upstream := newRecordingUpstream(test)
	testHarness := egressHarness(test, upstream.port(), 0)
	port := upstream.port()
	testCases := []string{
		"tunnel.test:0" + port, // leading zero
		"tunnel.test:+" + port,
		"tunnel.test:0",
		"tunnel.test:65536",
		"tunnel.test:99999999999999999999",
		"tunnel.test:" + port + "x",
		"tunnel.test:",
		"tunnel.test",
		"[::1]",
		"::1:" + port,
		"user@tunnel.test:" + port,
		"local%68ost:" + port,
		":" + port,
	}
	for _, connectTarget := range testCases {
		test.Run(connectTarget, func(test *testing.T) {
			_, _, status := openTunnel(test, testHarness, connectTarget)
			if status != http.StatusBadRequest {
				test.Fatalf("status %d, want 400", status)
			}
		})
	}
	if received := upstream.receivedBytes(); len(received) != 0 {
		test.Fatalf("upstream received %d bytes", len(received))
	}
}

// The upstream finishes first: its FIN goes on, the client's direction stays open.
func TestTunnelHalfClose(test *testing.T) {
	listener, listenError := (&net.ListenConfig{}).Listen(test.Context(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	test.Cleanup(func() { _ = listener.Close() })
	received := make(chan []byte, 1)
	go func() {
		connection, acceptError := listener.Accept()
		if acceptError != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.WriteString(connection, "from-upstream")
		closeWrite(connection)
		data, _ := io.ReadAll(connection)
		received <- data
	}()
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	testHarness := egressHarness(test, port, 0)
	connection, reader, status := openTunnel(test, testHarness, "tunnel.test:"+port)
	if status != http.StatusOK {
		test.Fatalf("status %d", status)
	}
	hello := clientHelloBytes(test, &tls.Config{ServerName: "tunnel.test", MinVersion: tls.VersionTLS12})
	_, _ = connection.Write(hello)
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	fromUpstream, readError := io.ReadAll(reader)
	if readError != nil || string(fromUpstream) != "from-upstream" {
		test.Fatalf("read %q %v", fromUpstream, readError)
	}
	if _, writeError := io.WriteString(connection, "late-data"); writeError != nil {
		test.Fatalf("client direction closed: %v", writeError)
	}
	closeWrite(connection)
	select {
	case data := <-received:
		if want := string(hello) + "late-data"; string(data) != want {
			test.Fatalf("upstream got %d bytes, want %d", len(data), len(want))
		}
	case <-time.After(5 * time.Second):
		test.Fatal("upstream got no EOF")
	}
	waitFor(test, func() bool { return strings.Contains(testHarness.logs.String(), `"event":"access.tunneled"`) })
}

// A CONNECT whose dial fails still writes its access line.
func TestTunnelDialFailureIsLogged(test *testing.T) {
	listener, listenError := (&net.ListenConfig{}).Listen(test.Context(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	_ = listener.Close() // nothing listens there any more
	testHarness := egressHarness(test, port, 0)
	if _, _, status := openTunnel(test, testHarness, "127.0.0.1:"+port); status != http.StatusBadGateway {
		test.Fatalf("status %d", status)
	}
	waitFor(test, func() bool { return strings.Contains(testHarness.logs.String(), `"event":"access.tunneled"`) })
	if !strings.Contains(testHarness.logs.String(), `"status":502`) {
		test.Fatalf("logs: %s", testHarness.logs.String())
	}
}

// Shutdown closes open tunnels and waits for their access line.
func TestShutdownClosesTunnels(test *testing.T) {
	upstream := newRecordingUpstream(test)
	testHarness := egressHarness(test, upstream.port(), 0)
	connection, reader, status := openTunnel(test, testHarness, "tunnel.test:"+upstream.port())
	if status != http.StatusOK {
		test.Fatalf("status %d", status)
	}
	_, _ = connection.Write(clientHelloBytes(test, &tls.Config{ServerName: "tunnel.test", MinVersion: tls.VersionTLS12}))
	// The upstream records at EOF only; wait until the tunnel counts as open.
	waitFor(test, func() bool { return testHarness.server.metrics.Tunnels.Load() == 1 })
	shutdownContext, cancel := context.WithTimeout(test.Context(), 5*time.Second)
	defer cancel()
	if shutdownError := testHarness.server.Shutdown(shutdownContext); shutdownError != nil {
		test.Fatal(shutdownError)
	}
	if !strings.Contains(testHarness.logs.String(), `"event":"access.tunneled"`) {
		test.Fatalf("no access line: %s", testHarness.logs.String())
	}
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, readError := io.Copy(io.Discard, reader); readError != nil {
		test.Fatalf("tunnel not closed: %v", readError)
	}
}

// An idle tunnel is closed; one busy direction keeps it open.
func TestTunnelIdleTimeout(test *testing.T) {
	listener, listenError := (&net.ListenConfig{}).Listen(test.Context(), "tcp", "127.0.0.1:0")
	if listenError != nil {
		test.Fatal(listenError)
	}
	test.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, acceptError := listener.Accept()
			if acceptError != nil {
				return
			}
			go func() {
				defer func() { _ = connection.Close() }()
				buffer := make([]byte, 4096)
				_, _ = connection.Read(buffer) // the ClientHello
				// "busy": a download longer than the idle timeout, in one direction.
				if _, writeError := io.WriteString(connection, "start"); writeError != nil {
					return
				}
				for range 8 {
					time.Sleep(50 * time.Millisecond)
					if _, writeError := io.WriteString(connection, "."); writeError != nil {
						return
					}
				}
				closeWrite(connection)
				_, _ = io.Copy(io.Discard, connection)
			}()
		}
	}()
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	yaml := fmt.Sprintf("egress:\n  allow: [\"tunnel.test:%s\"]\nservices:\n  - {name: svc, agents: [a], target: \"https://svc.example.com:443\", inject: [], methods: [GET], paths: [/]}\n", port)
	testHarness := newHarness(test, yaml, harnessOptions{
		egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		egressHosts:        testHostAddresses,
		tunnelIdleTimeout:  150 * time.Millisecond,
	})
	hello := clientHelloBytes(test, &tls.Config{ServerName: "tunnel.test", MinVersion: tls.VersionTLS12})

	// Busy in one direction for 400 ms: stays open, all data arrives.
	connection, reader, _ := openTunnel(test, testHarness, "tunnel.test:"+port)
	_, _ = connection.Write(hello)
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	data, readError := io.ReadAll(reader)
	if readError != nil || string(data) != "start........" {
		test.Fatalf("busy tunnel: %q %v", data, readError)
	}
	_ = connection.Close()

	// Idle: hello from the client, one answer from the upstream, then silence.
	idleUpstream, idleListenError := (&net.ListenConfig{}).Listen(test.Context(), "tcp", "127.0.0.1:0")
	if idleListenError != nil {
		test.Fatal(idleListenError)
	}
	test.Cleanup(func() { _ = idleUpstream.Close() })
	go func() {
		connection, acceptError := idleUpstream.Accept()
		if acceptError != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = io.Copy(io.Discard, connection)
	}()
	idlePort := fmt.Sprint(idleUpstream.Addr().(*net.TCPAddr).Port)
	idleHarness := newHarness(test, fmt.Sprintf("egress:\n  allow: [\"tunnel.test:%s\"]\nservices:\n  - {name: svc, agents: [a], target: \"https://svc.example.com:443\", inject: [], methods: [GET], paths: [/]}\n", idlePort), harnessOptions{
		egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		egressHosts:        testHostAddresses,
		tunnelIdleTimeout:  150 * time.Millisecond,
	})
	idleConnection, idleReader, _ := openTunnel(test, idleHarness, "tunnel.test:"+idlePort)
	_, _ = idleConnection.Write(hello)
	started := time.Now()
	_ = idleConnection.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, readError := io.Copy(io.Discard, idleReader); readError != nil {
		test.Fatalf("idle tunnel not closed: %v", readError)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		test.Fatalf("closed after %v", elapsed)
	}
	waitFor(test, func() bool { return strings.Contains(idleHarness.logs.String(), `"event":"access.tunneled"`) })
}

// A host on the egress list of one agent is not open to the others.
func TestEgressPerAgent(test *testing.T) {
	upstream := newRecordingUpstream(test)
	port := upstream.port()
	testHarness := newHarness(test, fmt.Sprintf(`egress:
  agents:
    a:
      allow: ["tunnel.test:%s"]
    b:
      allow: ["127.0.0.1:%s"]
services:
  - name: svc
    agents: [a]
    target: https://svc.example.com:443
    inject: []
    methods: [GET]
    paths: [/]
`, port, port), harnessOptions{egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, egressHosts: testHostAddresses})
	if _, _, status := openTunnel(test, testHarness, "tunnel.test:"+port); status != http.StatusOK {
		test.Errorf("own list: status %d", status)
	}
	if _, _, status := openTunnel(test, testHarness, "127.0.0.1:"+port); status != http.StatusForbidden {
		test.Errorf("list of another agent: status %d", status)
	}
	if !strings.Contains(testHarness.logs.String(), `"reason":"not_allowed"`) {
		test.Errorf("denial not logged: %s", testHarness.logs.String())
	}
}

// A service rule does not close its host to tunnels, which carry no secret.
func TestTunnelToServiceHost(test *testing.T) {
	upstream := newRecordingUpstream(test)
	port := upstream.port()
	testHarness := newHarness(test, fmt.Sprintf(`egress:
  allow: ["tunnel.test:%s"]
services:
  - name: svc
    agents: [a]
    target: https://tunnel.test:%s
    secret: /run/secrets/up
    inject:
      - header: X-Api-Key
        value: "{secret}"
    methods: [GET]
    paths: [/]
`, port, port), harnessOptions{egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, egressHosts: testHostAddresses})
	if _, _, status := openTunnel(test, testHarness, "tunnel.test:"+port); status != http.StatusOK {
		test.Fatalf("status %d: %s", status, testHarness.logs.String())
	}
}

// egress private_cidrs open a private network to tunnels, for the agents they name.
func TestEgressPrivateCIDRs(test *testing.T) {
	upstream := newRecordingUpstream(test)
	port := upstream.port()
	for _, testCase := range []struct {
		name, egress string
		want         int
	}{
		{"shared", "  private_cidrs: [127.0.0.0/8]\n", http.StatusOK},
		{"own", "  agents: {a: {private_cidrs: [127.0.0.1]}}\n", http.StatusOK},
		{"another agent's", "  agents: {b: {private_cidrs: [127.0.0.0/8]}}\n", http.StatusForbidden},
		{"none", "", http.StatusForbidden},
	} {
		test.Run(testCase.name, func(test *testing.T) {
			testHarness := newHarness(test, fmt.Sprintf(`egress:
  allow: ["tunnel.test:%s"]
%sservices:
  - {name: svc, agents: [a], target: "https://svc.example.com:443", inject: [], methods: [GET], paths: [/]}
`, port, testCase.egress), harnessOptions{egressHosts: testHostAddresses})
			if _, _, status := openTunnel(test, testHarness, "tunnel.test:"+port); status != testCase.want {
				test.Fatalf("status %d: %s", status, testHarness.logs.String())
			}
			if testCase.want == http.StatusForbidden && !strings.Contains(testHarness.logs.String(), `"reason":"private_target"`) {
				test.Errorf("denial not logged: %s", testHarness.logs.String())
			}
		})
	}
}

// With default: allow, a deny entry without a port closes every port of the host.
func TestEgressDenyWithoutPort(test *testing.T) {
	upstream := newRecordingUpstream(test)
	port := upstream.port()
	testHarness := newHarness(test, `egress:
  default: allow
  deny: [tunnel.test]
services:
  - name: svc
    agents: [a]
    target: https://svc.example.com:443
    inject: []
    methods: [GET]
    paths: [/]
`, harnessOptions{egressPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, egressHosts: testHostAddresses})
	if _, _, status := openTunnel(test, testHarness, "tunnel.test:"+port); status != http.StatusForbidden {
		test.Errorf("denied host on port %s: status %d", port, status)
	}
	if _, _, status := openTunnel(test, testHarness, "127.0.0.1:"+port); status != http.StatusOK {
		test.Errorf("host that is not denied: status %d", status)
	}
}
