// SPDX-License-Identifier: AGPL-3.0-or-later

// Package auth checks agent tokens; the proxy stores only their SHA-256.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
)

const prefix = redact.TokenPrefix

const tokenLength = len(prefix) + 43 // 32 bytes base64url without padding

// NewToken returns a new random token and its hex SHA-256.
func NewToken() (token, hash string, failure error) {
	var randomBytes [32]byte
	if _, readError := rand.Read(randomBytes[:]); readError != nil {
		return "", "", readError
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(randomBytes[:])
	digest := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(digest[:]), nil
}

func wellFormed(token string) bool {
	if len(token) != tokenLength || !strings.HasPrefix(token, prefix) {
		return false
	}
	_, decodeError := base64.RawURLEncoding.DecodeString(token[len(prefix):])
	return decodeError == nil
}

// Searched in order; API clients send the agent token in place of their key.
var tokenHeaders = []string{"Proxy-Authorization", "X-Api-Key", "Authorization", "X-Goog-Api-Key", "Api-Key"}

type Result struct {
	Agent  *config.Agent
	Header string // header that carried the token, removed by the caller
	Found  bool   // a token-shaped value was present
}

// Identify compares the token with every agent in constant time.
func Identify(header http.Header, agents []*config.Agent) Result {
	for _, name := range tokenHeaders {
		for _, value := range header.Values(name) {
			token, found := extract(value)
			if !found {
				continue
			}
			result := Result{Header: name, Found: true}
			if !wellFormed(token) {
				return result
			}
			digest := sha256.Sum256([]byte(token))
			for _, agent := range agents {
				if subtle.ConstantTimeCompare(digest[:], agent.TokenHash[:]) == 1 {
					result.Agent = agent
				}
			}
			return result
		}
	}
	return Result{}
}

// extract accepts "Bearer x", Basic (as user or password) and a bare value.
func extract(value string) (string, bool) {
	value = strings.TrimSpace(value)
	scheme, rest, hasSpace := strings.Cut(value, " ")
	if hasSpace {
		rest = strings.TrimSpace(rest)
		switch strings.ToLower(scheme) {
		case "bearer", "token": // token: Gitea clients
			return rest, strings.HasPrefix(rest, prefix)
		case "basic":
			decoded, decodeError := base64.StdEncoding.DecodeString(rest)
			if decodeError != nil {
				return "", false
			}
			user, password, _ := strings.Cut(string(decoded), ":")
			if strings.HasPrefix(password, prefix) {
				return password, true
			}
			return user, strings.HasPrefix(user, prefix)
		}
		return "", false
	}
	return value, strings.HasPrefix(value, prefix)
}

// StripTokens drops every token-shaped header value; query and body stay.
func StripTokens(header http.Header) {
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		values := header.Values(name)
		keep := values[:0:0]
		for _, value := range values {
			if _, found := extract(value); !found && !redact.ContainsToken(value) {
				keep = append(keep, value)
			}
		}
		if len(keep) == len(values) {
			continue
		}
		header.Del(name)
		for _, value := range keep {
			header.Add(name, value)
		}
	}
}

// BearerMatches compares the hash of a bearer token in constant time.
func BearerMatches(authorization string, hash [32]byte) bool {
	scheme, token, hasSpace := strings.Cut(strings.TrimSpace(authorization), " ")
	if !hasSpace || !strings.EqualFold(scheme, "bearer") {
		return false
	}
	token = strings.TrimSpace(token)
	if !wellFormed(token) {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(digest[:], hash[:]) == 1
}
