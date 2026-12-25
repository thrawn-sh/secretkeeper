// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
)

// A rule that injects a secret sends exactly that credential. Credentials
// the client adds itself are dropped: which of two credentials counts is up
// to the upstream, and where the client's own wins, the allowed host becomes
// a way into an account the rule never meant, while the access line still
// names the rule. Rules without a secret forward what the client sends.

// credentialHeaders are request headers that carry a credential and do not
// show it in their name.
var credentialHeaders = map[string]bool{
	"authorization": true, "cookie": true, "x-registry-auth": true, "x-jfrog-art-api": true,
	"ocp-apim-subscription-key": true, "x-functions-key": true, "dd-application-key": true,
}

// credentialHeaderParts mark a request header as a credential wherever
// they appear in its lower-case name (Private-Token, X-Api-Key, X-Auth-Token).
var credentialHeaderParts = []string{"token", "api-key", "apikey", "api_key", "x-auth-", "secret", "password", "passwd", "credential"}

// credentialQuery are query parameters that carry a credential, in lower
// case. Only whole names: "page_token" and "continuationToken" are paging.
var credentialQuery = map[string]bool{
	"access_token": true, "private_token": true, "job_token": true, "token": true, "auth_token": true,
	"oauth_token": true, "api_key": true, "apikey": true, "api-key": true, "key": true, "password": true,
	"client_secret": true, "sig": true, "x-amz-signature": true, "x-amz-security-token": true, "x-goog-signature": true,
}

// subprotocolHeader is the canonical name of Sec-WebSocket-Protocol.
const subprotocolHeader = "Sec-Websocket-Protocol"

// maximumSubprotocolLength is the longest WebSocket subprotocol entry a
// rule with a secret forwards. Registered subprotocol names are shorter;
// longer entries are tokens ("bearer.<token>").
const maximumSubprotocolLength = 40

func isCredentialHeader(name string) bool {
	lowerName := strings.ToLower(name)
	if credentialHeaders[lowerName] {
		return true
	}
	for _, part := range credentialHeaderParts {
		if strings.Contains(lowerName, part) {
			return true
		}
	}
	return false
}

// credentialPolicy says which client credentials a rule drops.
type credentialPolicy struct {
	// active is set for rules that inject a secret.
	active bool
	// headers (canonical) and query (lower case) are the names that pass:
	// the rule sets them itself, or lists them in forward_credentials.
	headers map[string]bool
	query   map[string]bool
	// setCookie lets Set-Cookie of the upstream reach the agent.
	setCookie bool
}

func newCredentialPolicy(rule *config.Rule) credentialPolicy {
	policy := credentialPolicy{active: rule.UsesSecret(), headers: map[string]bool{}, query: map[string]bool{}, setCookie: rule.ForwardCredentials.SetCookie}
	for _, injection := range rule.Inject {
		if injection.Kind == config.InjectQuery {
			policy.query[strings.ToLower(injection.Name)] = true
		} else {
			policy.headers[http.CanonicalHeaderKey(injection.Name)] = true
		}
	}
	for _, name := range rule.ForwardCredentials.Headers {
		policy.headers[name] = true
	}
	for _, name := range rule.ForwardCredentials.Query {
		policy.query[name] = true
	}
	return policy
}

// clientCredentials finds what the policy drops from a request: the header
// names, the WebSocket subprotocol entries that stay (only when some are
// dropped), the query without the dropped parameters, and the sorted names
// of everything dropped, for the log. tokenHeader carried the agent token;
// it is removed anyway and not reported.
func (policy credentialPolicy) clientCredentials(header http.Header, rawQuery, tokenHeader string) (dropHeaders []string, subprotocols []string, forwardedQuery string, dropped []string) {
	forwardedQuery = rawQuery
	if !policy.active {
		return nil, nil, forwardedQuery, nil
	}
	for name := range header {
		if name == tokenHeader || policy.headers[name] {
			continue
		}
		if name == subprotocolHeader {
			kept, removed := splitSubprotocols(header.Values(name))
			if removed {
				subprotocols = kept
				dropHeaders = append(dropHeaders, name)
				dropped = append(dropped, name)
			}
			continue
		}
		if isCredentialHeader(name) {
			dropHeaders = append(dropHeaders, name)
			dropped = append(dropped, name)
		}
	}
	if rawQuery != "" {
		var keep []string
		for _, keyValue := range strings.Split(rawQuery, "&") {
			key, _, _ := strings.Cut(keyValue, "=")
			if decodedKey, decodeError := url.QueryUnescape(key); decodeError == nil {
				key = decodedKey
			}
			lowerKey := strings.ToLower(key)
			if credentialQuery[lowerKey] && !policy.query[lowerKey] {
				if name := "?" + lowerKey; !slices.Contains(dropped, name) {
					dropped = append(dropped, name)
				}
				continue
			}
			keep = append(keep, keyValue)
		}
		forwardedQuery = strings.Join(keep, "&")
	}
	slices.Sort(dropHeaders)
	slices.Sort(dropped)
	return dropHeaders, subprotocols, forwardedQuery, dropped
}

// splitSubprotocols returns the entries of Sec-WebSocket-Protocol values
// that are short enough to be protocol names, and whether any was longer.
func splitSubprotocols(values []string) (kept []string, removed bool) {
	for _, value := range values {
		for _, entry := range strings.Split(value, ",") {
			entry = strings.TrimSpace(entry)
			switch {
			case entry == "":
			case len(entry) > maximumSubprotocolLength:
				removed = true
			default:
				kept = append(kept, entry)
			}
		}
	}
	return kept, removed
}

// dropSetCookie removes cookies the upstream sets, from a rule that injects
// a secret, and returns how many there were: a session opened with the
// secret is a credential the proxy does not know, so it could not be
// masked later, and whoever the agent hands it to can use it outside the
// rule.
func (policy credentialPolicy) dropSetCookie(header http.Header) int {
	if !policy.active || policy.setCookie {
		return 0
	}
	dropped := len(header.Values("Set-Cookie")) + len(header.Values("Set-Cookie2"))
	header.Del("Set-Cookie")
	header.Del("Set-Cookie2")
	return dropped
}
