// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

// This is the only file of the proxy that may call Reveal (see
// internal/secret/reveal_lint_test.go).

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/redact"
)

func render(template config.Template) string {
	var builder strings.Builder
	for _, part := range template.Parts {
		if part.Secret != nil {
			builder.WriteString(part.Secret.Reveal())
		} else {
			builder.WriteString(part.Literal)
		}
	}
	return builder.String()
}

// inject applies the rule's injections to the outgoing request: every
// existing occurrence is removed first, then the rule's value is set.
func inject(outgoing *http.Request, rule *config.Rule) {
	query := outgoing.URL.RawQuery
	for _, injection := range rule.Inject {
		switch injection.Kind {
		case config.InjectHeader, config.InjectWebSocketSubprotocol:
			outgoing.Header.Del(injection.Name)
			outgoing.Header.Set(injection.Name, render(injection.Value))
		case config.InjectBasic:
			outgoing.Header.Del("Authorization")
			credentials := render(injection.User) + ":" + render(injection.Value)
			outgoing.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credentials)))
		case config.InjectQuery:
			query = setQuery(query, injection.Name, render(injection.Value))
		}
	}
	outgoing.URL.RawQuery = query
}

// setQuery removes every parameter named name (case-insensitive, after
// decoding) and appends name=value.
func setQuery(rawQuery, name, value string) string {
	remaining := removeQuery(rawQuery, []string{name})
	if remaining != "" {
		remaining += "&"
	}
	return remaining + url.QueryEscape(name) + "=" + url.QueryEscape(value)
}

// removeQuery drops parameters by name (case-insensitive) from a raw query.
func removeQuery(rawQuery string, names []string) string {
	if rawQuery == "" || len(names) == 0 {
		return rawQuery
	}
	var keep []string
	for _, keyValue := range strings.Split(rawQuery, "&") {
		key, _, _ := strings.Cut(keyValue, "=")
		if decodedKey, decodeError := url.QueryUnescape(key); decodeError == nil {
			key = decodedKey
		}
		drop := false
		for _, name := range names {
			if strings.EqualFold(key, name) {
				drop = true
				break
			}
		}
		if !drop {
			keep = append(keep, keyValue)
		}
	}
	return strings.Join(keep, "&")
}

// redactSet builds the response redaction set: every loaded secret and
// the "user:password" of every basic auth injection.
func redactSet(configuration *config.Config) *redact.Set {
	var extras []redact.Extra
	for _, rule := range configuration.Rules {
		for _, injection := range rule.Inject {
			if injection.Kind == config.InjectBasic && len(injection.Value.Secrets()) > 0 {
				name := injection.Value.Secrets()[0].Name()
				extras = append(extras, redact.Extra{Name: name, Value: render(injection.User) + ":" + render(injection.Value)})
			}
		}
	}
	return redact.NewSetWith(configuration.Secrets, extras)
}

// injectedQuery lists the query parameters the rule sets.
func injectedQuery(rule *config.Rule) []string {
	var names []string
	for _, injection := range rule.Inject {
		if injection.Kind == config.InjectQuery {
			names = append(names, injection.Name)
		}
	}
	return names
}
