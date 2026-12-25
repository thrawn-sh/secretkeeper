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
	"slices"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
)

// Prefix starts every agent token.
const Prefix = "skp_"

const tokenLength = len(Prefix) + 43 // 32 bytes base64url without padding

// NewToken returns a new random token and its hex SHA-256.
func NewToken() (token, hash string, failure error) {
	var randomBytes [32]byte
	if _, readError := rand.Read(randomBytes[:]); readError != nil {
		return "", "", readError
	}
	token = Prefix + base64.RawURLEncoding.EncodeToString(randomBytes[:])
	digest := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(digest[:]), nil
}

// wellFormed checks the token format before hashing.
func wellFormed(token string) bool {
	if len(token) != tokenLength || !strings.HasPrefix(token, Prefix) {
		return false
	}
	_, decodeError := base64.RawURLEncoding.DecodeString(token[len(Prefix):])
	return decodeError == nil
}

// Headers searched for a token, in order: the proxy's own header, then the
// headers in which API clients send their key (the agent token takes the
// place of the key): x-api-key (Anthropic), Authorization (OpenAI and
// compatible), x-goog-api-key (Gemini), api-key (Azure OpenAI).
var tokenHeaders = []string{"Proxy-Authorization", "X-Api-Key", "Authorization", "X-Goog-Api-Key", "Api-Key"}

// Result of Identify.
type Result struct {
	Agent  *config.Agent
	Header string // header that carried the token, removed by the caller
	Found  bool   // a token-shaped value was present
}

// Identify finds the agent token in the request headers and returns the
// matching agent. All agents are compared in constant time.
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

// extract gets a skp_ token from "Bearer x", "Basic b64(user:x)" (token
// as user or password) or a bare value.
func extract(value string) (string, bool) {
	value = strings.TrimSpace(value)
	scheme, rest, hasSpace := strings.Cut(value, " ")
	if hasSpace {
		rest = strings.TrimSpace(rest)
		switch strings.ToLower(scheme) {
		case "bearer":
			return rest, strings.HasPrefix(rest, Prefix)
		case "basic":
			decoded, decodeError := base64.StdEncoding.DecodeString(rest)
			if decodeError != nil {
				return "", false
			}
			user, password, _ := strings.Cut(string(decoded), ":")
			if strings.HasPrefix(password, Prefix) {
				return password, true
			}
			return user, strings.HasPrefix(user, Prefix)
		}
		return "", false
	}
	return value, strings.HasPrefix(value, Prefix)
}

// StripTokens removes every header value that carries a skp_ token, in
// any header, so no agent token (valid or not) leaves the proxy in a
// header. Tokens in the query or body are the agent's own doing and are
// not touched.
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
			if _, found := extract(value); !found && !ContainsToken(value) {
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

// ContainsToken reports whether text contains something shaped like an
// agent token: the prefix followed by at least 20 base64url characters.
func ContainsToken(text string) bool {
	for rest := text; ; {
		index := strings.Index(rest, Prefix)
		if index < 0 {
			return false
		}
		rest = rest[index+len(Prefix):]
		length := 0
		for length < len(rest) && isBase64URLCharacter(rest[length]) {
			length++
		}
		if length >= 20 {
			return true
		}
	}
}

func isBase64URLCharacter(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' || character == '-' || character == '_'
}

// BearerMatches reports whether an Authorization value is "Bearer
// <token>" with a well-formed token whose SHA-256 is hash, compared in
// constant time.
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
