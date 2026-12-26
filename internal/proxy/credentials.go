// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"net/http"
	"slices"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/target"
)

// A rule that injects a secret drops credentials the client adds: where the
// client's own wins, the host opens an account the rule never meant.

// Credential headers whose name does not say so.
var credentialHeaders = map[string]bool{
	"cookie": true, "x-jfrog-art-api": true,
	"ocp-apim-subscription-key": true, "x-functions-key": true, "dd-application-key": true,
}

// No credential despite "auth": npm names its login method with every request.
var harmlessHeaders = map[string]bool{"npm-auth-type": true}

// Anywhere in the lower-case name: Private-Token, X-Api-Key, X-Access-Key.
var credentialHeaderParts = []string{"token", "api-key", "apikey", "api_key", "access-key", "accesskey", "master-key", "secret", "password", "passwd", "credential"}

// Whole names in lower case: "page_token" and "continuationToken" are paging.
var credentialQuery = map[string]bool{
	"access_token": true, "private_token": true, "job_token": true, "token": true, "auth_token": true,
	"oauth_token": true, "api_key": true, "apikey": true, "api-key": true, "key": true, "password": true,
	"client_secret": true, "sig": true, "x-amz-signature": true, "x-amz-security-token": true, "x-goog-signature": true,
}

// Canonical form of Sec-WebSocket-Protocol.
const subprotocolHeader = "Sec-Websocket-Protocol"

// Registered subprotocol names are shorter; longer entries are tokens.
const maximumSubprotocolLength = 40

func isCredentialHeader(name string) bool {
	lowerName := strings.ToLower(name)
	if harmlessHeaders[lowerName] {
		return false
	}
	if credentialHeaders[lowerName] || containsAuth(lowerName) {
		return true
	}
	for _, part := range credentialHeaderParts {
		if strings.Contains(lowerName, part) {
			return true
		}
	}
	return false
}

// containsAuth finds "auth" as in Authorization and X-Sentry-Auth, not as in X-Author.
func containsAuth(lowerName string) bool {
	for {
		_, following, found := strings.Cut(lowerName, "auth")
		if !found {
			return false
		}
		if !strings.HasPrefix(following, "or") || strings.HasPrefix(following, "oriz") || strings.HasPrefix(following, "oris") {
			return true
		}
		lowerName = following
	}
}

// credentialPolicy says which client credentials a rule drops.
type credentialPolicy struct {
	// Set for rules that inject a secret.
	active bool
	// Names that pass: set by the rule itself or listed in forward_credentials.
	headers map[string]bool
	query   map[string]bool
	// Set-Cookie of the upstream reaches the agent.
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

// clientCredentials finds what the policy drops; tokenHeader is removed anyway
// and not reported.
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
		for key, part := range target.QueryParts(rawQuery) {
			lowerKey := strings.ToLower(key)
			if credentialQuery[lowerKey] && !policy.query[lowerKey] {
				if name := "?" + lowerKey; !slices.Contains(dropped, name) {
					dropped = append(dropped, name)
				}
				continue
			}
			keep = append(keep, part)
		}
		forwardedQuery = strings.Join(keep, "&")
	}
	slices.Sort(dropHeaders)
	slices.Sort(dropped)
	return dropHeaders, subprotocols, forwardedQuery, dropped
}

// splitSubprotocols keeps the entries short enough to be protocol names.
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

// A session opened with the secret is a credential the proxy cannot mask.
func (policy credentialPolicy) dropSetCookie(header http.Header) int {
	if !policy.active || policy.setCookie {
		return 0
	}
	dropped := len(header.Values("Set-Cookie")) + len(header.Values("Set-Cookie2"))
	header.Del("Set-Cookie")
	header.Del("Set-Cookie2")
	return dropped
}
