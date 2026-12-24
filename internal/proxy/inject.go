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

func render(t config.Template) string {
	var sb strings.Builder
	for _, p := range t.Parts {
		if p.Secret != nil {
			sb.WriteString(p.Secret.Reveal())
		} else {
			sb.WriteString(p.Literal)
		}
	}
	return sb.String()
}

// inject applies the rule's injections to the outgoing request: every
// existing occurrence is removed first, then the rule's value is set.
func inject(out *http.Request, r *config.Rule) {
	q := out.URL.RawQuery
	for _, in := range r.Inject {
		switch in.Kind {
		case config.InjectHeader, config.InjectWSSubprotocol:
			out.Header.Del(in.Name)
			out.Header.Set(in.Name, render(in.Value))
		case config.InjectBasic:
			out.Header.Del("Authorization")
			cred := render(in.User) + ":" + render(in.Value)
			out.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cred)))
		case config.InjectQuery:
			q = setQuery(q, in.Name, render(in.Value))
		}
	}
	out.URL.RawQuery = q
}

// setQuery removes every parameter named name (case-insensitive, after
// decoding) and appends name=value.
func setQuery(raw, name, value string) string {
	parts := removeQuery(raw, []string{name})
	if parts != "" {
		parts += "&"
	}
	return parts + url.QueryEscape(name) + "=" + url.QueryEscape(value)
}

// removeQuery drops parameters by name (case-insensitive) from a raw query.
func removeQuery(raw string, names []string) string {
	if raw == "" || len(names) == 0 {
		return raw
	}
	var keep []string
	for _, kv := range strings.Split(raw, "&") {
		k, _, _ := strings.Cut(kv, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		drop := false
		for _, n := range names {
			if strings.EqualFold(k, n) {
				drop = true
				break
			}
		}
		if !drop {
			keep = append(keep, kv)
		}
	}
	return strings.Join(keep, "&")
}

// redactSet builds the response redaction set of a rule: its secrets and
// the "user:password" of basic auth injections.
func redactSet(r *config.Rule) *redact.Set {
	var extras []redact.Extra
	for _, in := range r.Inject {
		if in.Kind == config.InjectBasic && len(in.Value.Secrets()) > 0 {
			name := in.Value.Secrets()[0].Name()
			extras = append(extras, redact.Extra{Name: name, Value: render(in.User) + ":" + render(in.Value)})
		}
	}
	return redact.NewSetWith(r.Secrets, extras)
}

// injectedQuery lists the query parameters the rule sets.
func injectedQuery(r *config.Rule) []string {
	var out []string
	for _, in := range r.Inject {
		if in.Kind == config.InjectQuery {
			out = append(out, in.Name)
		}
	}
	return out
}
