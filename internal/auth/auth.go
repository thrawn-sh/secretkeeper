// SPDX-License-Identifier: AGPL-3.0-or-later

// Package auth handles agent tokens: "skp_" followed by 32 random bytes in
// base64url. The proxy stores only SHA-256 hashes.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
)

// Prefix starts every agent token.
const Prefix = "skp_"

const tokenLen = len(Prefix) + 43 // 32 bytes base64url without padding

// NewToken returns a new random token and its hex SHA-256.
func NewToken() (token, hash string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = Prefix + base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

// wellFormed checks the token format before hashing.
func wellFormed(t string) bool {
	if len(t) != tokenLen || !strings.HasPrefix(t, Prefix) {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(t[len(Prefix):])
	return err == nil
}

// Headers searched for a token, in order.
var tokenHeaders = []string{"Proxy-Authorization", "X-Api-Key", "Authorization"}

// Result of Identify.
type Result struct {
	Agent  *config.Agent
	Header string // header that carried the token, removed by the caller
	Found  bool   // a token-shaped value was present
}

// Identify finds the agent token in the request headers and returns the
// matching agent. All agents are compared in constant time.
func Identify(h http.Header, agents []*config.Agent) Result {
	for _, name := range tokenHeaders {
		for _, v := range h.Values(name) {
			tok, ok := extract(v)
			if !ok {
				continue
			}
			res := Result{Header: name, Found: true}
			if !wellFormed(tok) {
				return res
			}
			sum := sha256.Sum256([]byte(tok))
			for _, a := range agents {
				if subtle.ConstantTimeCompare(sum[:], a.TokenHash[:]) == 1 {
					res.Agent = a
				}
			}
			return res
		}
	}
	return Result{}
}

// extract gets a skp_ token from "Bearer x", "Basic b64(user:x)" (token
// as user or password) or a bare value.
func extract(v string) (string, bool) {
	v = strings.TrimSpace(v)
	scheme, rest, hasSpace := strings.Cut(v, " ")
	if hasSpace {
		rest = strings.TrimSpace(rest)
		switch strings.ToLower(scheme) {
		case "bearer":
			return rest, strings.HasPrefix(rest, Prefix)
		case "basic":
			dec, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				return "", false
			}
			user, pass, _ := strings.Cut(string(dec), ":")
			if strings.HasPrefix(pass, Prefix) {
				return pass, true
			}
			return user, strings.HasPrefix(user, Prefix)
		}
		return "", false
	}
	return v, strings.HasPrefix(v, Prefix)
}

// StripTokens removes every header value that carries a skp_ token, so no
// agent token (valid or not) ever leaves the proxy.
func StripTokens(h http.Header) {
	for _, name := range tokenHeaders {
		vals := h.Values(name)
		keep := vals[:0:0]
		for _, v := range vals {
			if _, ok := extract(v); !ok && !strings.Contains(v, Prefix) {
				keep = append(keep, v)
			}
		}
		if len(keep) == len(vals) {
			continue
		}
		h.Del(name)
		for _, v := range keep {
			h.Add(name, v)
		}
	}
}
