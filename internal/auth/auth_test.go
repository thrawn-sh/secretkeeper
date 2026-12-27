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

func newAgent(test *testing.T, name string) (*config.Agent, string) {
	test.Helper()
	token, hash, tokenError := NewToken()
	if tokenError != nil {
		test.Fatal(tokenError)
	}
	agent := &config.Agent{Name: name}
	hashBytes, _ := hex.DecodeString(hash)
	copy(agent.TokenHash[:], hashBytes)
	return agent, token
}

func TestNewToken(test *testing.T) {
	token, hash, _ := NewToken()
	if !wellFormed(token) || len(hash) != 64 {
		test.Fatalf("%q %q", token, hash)
	}
	secondToken, _, _ := NewToken()
	if token == secondToken {
		test.Fatal("not random")
	}
}

func TestIdentify(test *testing.T) {
	agentA, tokenA := newAgent(test, "a")
	agentB, tokenB := newAgent(test, "b")
	agents := []*config.Agent{agentA, agentB}
	basic := func(user, password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
	}
	testCases := []struct {
		name       string
		header     http.Header
		agent      string
		wantHeader string
		wantFound  bool
	}{
		{"proxy bearer", http.Header{"Proxy-Authorization": {"Bearer " + tokenA}}, "a", "Proxy-Authorization", true},
		{"proxy basic pass", http.Header{"Proxy-Authorization": {basic("x", tokenB)}}, "b", "Proxy-Authorization", true},
		{"proxy basic user", http.Header{"Proxy-Authorization": {basic(tokenB, "")}}, "b", "Proxy-Authorization", true},
		{"x-api-key", http.Header{"X-Api-Key": {tokenA}}, "a", "X-Api-Key", true},
		{"authorization", http.Header{"Authorization": {"Bearer " + tokenB}}, "b", "Authorization", true},
		{"authorization token scheme", http.Header{"Authorization": {"token " + tokenA}}, "a", "Authorization", true},
		{"token scheme any case", http.Header{"Authorization": {"Token " + tokenB}}, "b", "Authorization", true},
		{"x-goog-api-key", http.Header{"X-Goog-Api-Key": {tokenA}}, "a", "X-Goog-Api-Key", true},
		{"api-key", http.Header{"Api-Key": {tokenB}}, "b", "Api-Key", true},
		{"the proxy's own header first", http.Header{"Api-Key": {tokenB}, "X-Goog-Api-Key": {tokenB}, "Proxy-Authorization": {"Bearer " + tokenA}}, "a", "Proxy-Authorization", true},
		{"a header that is not searched", http.Header{"X-Custom-Key": {tokenA}}, "", "", false},
		{"order", http.Header{"Authorization": {"Bearer " + tokenB}, "Proxy-Authorization": {"Bearer " + tokenA}}, "a", "Proxy-Authorization", true},
		{"skip non-token", http.Header{"Proxy-Authorization": {"Bearer other"}, "X-Api-Key": {tokenA}}, "a", "X-Api-Key", true},
		{"unknown", http.Header{"X-Api-Key": {"skp_" + strings.Repeat("A", 43)}}, "", "X-Api-Key", true},
		{"malformed", http.Header{"X-Api-Key": {"skp_short"}}, "", "X-Api-Key", true},
		{"none", http.Header{"Authorization": {"Bearer sk-ant-xyz"}}, "", "", false},
	}
	for _, testCase := range testCases {
		result := Identify(testCase.header, agents)
		got := ""
		if result.Agent != nil {
			got = result.Agent.Name
		}
		if got != testCase.agent || result.Header != testCase.wantHeader || result.Found != testCase.wantFound {
			test.Errorf("%s: %q %q %v", testCase.name, got, result.Header, result.Found)
		}
	}
}

func TestStripTokens(test *testing.T) {
	_, token := newAgent(test, "a")
	header := http.Header{
		"Authorization": {"Bearer " + token},
		"X-Api-Key":     {"keep-me", token},
		"X-Forwarded":   {"for=agent; token=" + token},
		"X-Short":       {"id=skp_abc"},
		"X-Gitea":       {"token " + token},
	}
	StripTokens(header)
	if header.Get("Authorization") != "" || len(header.Values("X-Api-Key")) != 1 || header.Get("X-Api-Key") != "keep-me" {
		test.Fatalf("%v", header)
	}
	if header.Get("X-Forwarded") != "" || header.Get("X-Gitea") != "" || header.Get("X-Short") != "id=skp_abc" {
		test.Fatalf("token in other header: %v", header)
	}
}
