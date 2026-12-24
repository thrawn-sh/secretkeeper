// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
)

func agent(t *testing.T, name string) (*config.Agent, string) {
	t.Helper()
	tok, hash, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	a := &config.Agent{Name: name}
	h, _ := hex.DecodeString(hash)
	copy(a.TokenHash[:], h)
	return a, tok
}

func TestNewToken(t *testing.T) {
	tok, hash, _ := NewToken()
	if !wellFormed(tok) || len(hash) != 64 {
		t.Fatalf("%q %q", tok, hash)
	}
	tok2, _, _ := NewToken()
	if tok == tok2 {
		t.Fatal("not random")
	}
}

func TestIdentify(t *testing.T) {
	a, tokA := agent(t, "a")
	b, tokB := agent(t, "b")
	agents := []*config.Agent{a, b}
	basic := func(u, p string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p)) }
	tests := []struct {
		name   string
		h      http.Header
		agent  string
		header string
		found  bool
	}{
		{"proxy bearer", http.Header{"Proxy-Authorization": {"Bearer " + tokA}}, "a", "Proxy-Authorization", true},
		{"proxy basic pass", http.Header{"Proxy-Authorization": {basic("x", tokB)}}, "b", "Proxy-Authorization", true},
		{"proxy basic user", http.Header{"Proxy-Authorization": {basic(tokB, "")}}, "b", "Proxy-Authorization", true},
		{"x-api-key", http.Header{"X-Api-Key": {tokA}}, "a", "X-Api-Key", true},
		{"authorization", http.Header{"Authorization": {"Bearer " + tokB}}, "b", "Authorization", true},
		{"order", http.Header{"Authorization": {"Bearer " + tokB}, "Proxy-Authorization": {"Bearer " + tokA}}, "a", "Proxy-Authorization", true},
		{"skip non-token", http.Header{"Proxy-Authorization": {"Bearer other"}, "X-Api-Key": {tokA}}, "a", "X-Api-Key", true},
		{"unknown", http.Header{"X-Api-Key": {"skp_" + strings.Repeat("A", 43)}}, "", "X-Api-Key", true},
		{"malformed", http.Header{"X-Api-Key": {"skp_short"}}, "", "X-Api-Key", true},
		{"none", http.Header{"Authorization": {"Bearer sk-ant-xyz"}}, "", "", false},
	}
	for _, tt := range tests {
		r := Identify(tt.h, agents)
		got := ""
		if r.Agent != nil {
			got = r.Agent.Name
		}
		if got != tt.agent || r.Header != tt.header || r.Found != tt.found {
			t.Errorf("%s: %q %q %v", tt.name, got, r.Header, r.Found)
		}
	}
}

func TestStripTokens(t *testing.T) {
	_, tok := agent(t, "a")
	h := http.Header{
		"Authorization": {"Bearer " + tok},
		"X-Api-Key":     {"keep-me", tok},
	}
	StripTokens(h)
	if h.Get("Authorization") != "" || len(h.Values("X-Api-Key")) != 1 || h.Get("X-Api-Key") != "keep-me" {
		t.Fatalf("%v", h)
	}
}
