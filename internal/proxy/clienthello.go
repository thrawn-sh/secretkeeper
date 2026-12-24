// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"time"

	"code.shadowhunt.de/open-source/secretkeeper/internal/hostmatch"
)

// maxClientHello limits the bytes read before a tunnel is allowed: a
// ClientHello with post-quantum key shares is over 1 KiB, the TLS limit
// for a handshake message is 64 KiB.
const maxClientHello = 64 << 10

// defaultClientHelloTimeout is how long a tunnel waits for the client's
// first message.
const defaultClientHelloTimeout = 10 * time.Second

// extensionEncryptedClientHello is the TLS extension type of ECH.
const extensionEncryptedClientHello = 0xfe0d

// Tunnel denial reasons of checkClientHello.
const (
	reasonNotTLS      = "not_tls"
	reasonSNIMismatch = "sni_mismatch"
	reasonECH         = "ech"
)

// clientHello is what the tunnel check learns from the client's first
// message.
type clientHello struct {
	serverName string // normalized; empty without SNI
	ech        bool   // encrypted_client_hello extension present
}

var errClientHelloRead = errors.New("client hello read")

// readClientHello reads the client's first TLS message from source with
// the standard library's parser, without answering: whatever the parser
// would send (alerts) is discarded. It returns the parsed hello and every
// byte it consumed, which must be forwarded unchanged.
func readClientHello(context context.Context, source io.Reader) (*clientHello, []byte, error) {
	var consumed bytes.Buffer
	connection := &recordingConnection{source: io.TeeReader(io.LimitReader(source, maxClientHello), &consumed)}
	var hello *clientHello
	server := tls.Server(connection, &tls.Config{
		// GetConfigForClient runs before version negotiation: every hello
		// reaches it, whatever versions it offers.
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(helloInformation *tls.ClientHelloInfo) (*tls.Config, error) {
			hello = &clientHello{serverName: helloInformation.ServerName}
			for _, extension := range helloInformation.Extensions {
				if extension == extensionEncryptedClientHello {
					hello.ech = true
				}
			}
			return nil, errClientHelloRead
		},
	})
	handshakeError := server.HandshakeContext(context)
	if hello == nil {
		if handshakeError == nil {
			handshakeError = errors.New("no client hello")
		}
		return nil, consumed.Bytes(), handshakeError
	}
	if hello.serverName != "" {
		normalized, normalizeError := hostmatch.Normalize(hello.serverName)
		if normalizeError != nil {
			return nil, consumed.Bytes(), normalizeError
		}
		hello.serverName = normalized
	}
	return hello, consumed.Bytes(), nil
}

// checkClientHello decides whether a tunnel to host may carry this hello:
// it must be TLS, and its SNI must name the CONNECT host. An IP target
// carries no SNI (RFC 6066) or the same address. A differing SNI with the
// ECH extension is encrypted ClientHello: the real name is hidden. The
// ECH extension with a matching SNI is GREASE and passes.
func checkClientHello(hello *clientHello, readError error, host string) (reason, detail string) {
	switch {
	case readError != nil || hello == nil:
		return reasonNotTLS, "the client did not start a TLS handshake"
	case hello.serverName == host:
		return "", ""
	case hostmatch.IsIP(host) && hello.serverName == "":
		return "", ""
	case hello.ech:
		return reasonECH, "encrypted ClientHello hides the server name"
	default:
		return reasonSNIMismatch, "the TLS server name differs from the CONNECT host"
	}
}

// recordingConnection is a read-only net.Conn for the TLS parser.
type recordingConnection struct {
	source io.Reader
}

func (connection *recordingConnection) Read(buffer []byte) (int, error) {
	return connection.source.Read(buffer)
}

// Write discards: the parser's alerts never reach the client.
func (connection *recordingConnection) Write(data []byte) (int, error) { return len(data), nil }
func (connection *recordingConnection) Close() error                   { return nil }
func (connection *recordingConnection) LocalAddr() net.Addr            { return &net.TCPAddr{} }
func (connection *recordingConnection) RemoteAddr() net.Addr           { return &net.TCPAddr{} }
func (connection *recordingConnection) SetDeadline(time.Time) error    { return nil }

func (connection *recordingConnection) SetReadDeadline(time.Time) error  { return nil }
func (connection *recordingConnection) SetWriteDeadline(time.Time) error { return nil }
