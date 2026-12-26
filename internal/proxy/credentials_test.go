// SPDX-License-Identifier: AGPL-3.0-or-later

package proxy

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"code.shadowhunt.de/open-source/secretkeeper/internal/config"
	"code.shadowhunt.de/open-source/secretkeeper/internal/secret"
)

// cookieSetter is an upstream that sets a session cookie on every response.
type cookieSetter struct{ next http.Handler }

func (setter cookieSetter) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	responseWriter.Header().Add("Set-Cookie", "session=opened-with-the-injected-key; Path=/")
	setter.next.ServeHTTP(responseWriter, request)
}

func credentialServices(port string) string {
	return fmt.Sprintf(`services:
  - name: up
    agents: [a]
    target: https://127.0.0.1:%s
    secret: /run/secrets/up
    private_cidrs: [127.0.0.1/32]
    inject:
      - header: X-Api-Key
        value: "{secret}"
    rules:
      - name: strict
        methods: [GET]
        paths: [/strict/]
      - name: lenient
        forward_credentials: [Cookie, X-Custom-Token, "?key", Set-Cookie]
        methods: [GET]
        paths: [/lenient/]
      - name: plain
        inject: []
        methods: [GET]
        paths: [/plain/]
`, port)
}

// A rule with a secret drops client credentials and the upstream's cookies.
func TestClientCredentialsDropped(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, cookieSetter{next: recorder}, false)
	testHarness := newHarness(test, credentialServices(upstreamPort(upstream)), harnessOptions{roots: roots})

	own := map[string]string{
		"Authorization": "Bearer foreign-key", "Cookie": "session=foreign-session", "Private-Token": "foreign-token",
		"X-Custom-Token": "foreign-custom", "X-Auth-Email": "foreign@example.org", "Ocp-Apim-Subscription-Key": "foreign-subscription",
		"X-Authorization": "Bearer foreign-bearer", "X-Sentry-Auth": "sentry_key=foreign-sentry",
	}
	harmless := map[string]string{"Idempotency-Key": "k1", "X-Other": "o", "Anthropic-Version": "2023-06-01", "X-Author": "someone"}
	const query = "access_token=foreign-access&page_token=p&KEY=foreign-key&q=1"
	send := func(path string) (recordedRequest, *reply) {
		test.Helper()
		request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, path+"?"+query), nil)
		for _, headers := range []map[string]string{own, harmless} {
			for name, value := range headers {
				request.Header.Set(name, value)
			}
		}
		response, body := testHarness.send(request, "a")
		if response.StatusCode != http.StatusOK {
			test.Fatalf("%s: status %d: %s", path, response.StatusCode, body)
		}
		received := recorder.recorded()
		return received[len(received)-1], response
	}
	check := func(received recordedRequest, wantPresent []string, wantQuery string) {
		test.Helper()
		for name := range own {
			if present := received.header.Get(name) != ""; present != slices.Contains(wantPresent, name) {
				test.Errorf("%s at the upstream: %v", name, present)
			}
		}
		for name, value := range harmless {
			if received.header.Get(name) != value {
				test.Errorf("%s did not reach the upstream", name)
			}
		}
		if received.query != wantQuery {
			test.Errorf("query at the upstream %q, want %q", received.query, wantQuery)
		}
	}

	received, response := send("/strict/x")
	check(received, nil, "page_token=p&q=1")
	if received.header.Get("X-Api-Key") != canary+"-up" {
		test.Error("injected key missing")
	}
	if cookies := response.Header.Values("Set-Cookie"); len(cookies) != 0 {
		test.Errorf("Set-Cookie reached the agent: %q", cookies)
	}
	logs := testHarness.logs.String()
	if !strings.Contains(logs, `"event":"security.credential_dropped"`) ||
		!strings.Contains(logs, `"names":["?access_token","?key","Authorization","Cookie","Ocp-Apim-Subscription-Key","Private-Token","X-Auth-Email","X-Authorization","X-Custom-Token","X-Sentry-Auth"]`) ||
		!strings.Contains(logs, `"rule":"up/strict"`) {
		test.Errorf("drop not logged: %s", logs)
	}
	if strings.Contains(logs, "foreign") {
		test.Errorf("a credential value was logged: %s", logs)
	}

	// The rule's exceptions pass, the rest is still dropped.
	received, response = send("/lenient/x")
	check(received, []string{"Cookie", "X-Custom-Token"}, "page_token=p&KEY=foreign-key&q=1")
	if cookies := response.Header.Values("Set-Cookie"); len(cookies) != 1 {
		test.Errorf("Set-Cookie with forward_credentials: %q", cookies)
	}

	// Without a secret nothing is dropped.
	received, response = send("/plain/x")
	check(received, []string{"Authorization", "Cookie", "Private-Token", "X-Custom-Token", "X-Auth-Email", "Ocp-Apim-Subscription-Key",
		"X-Authorization", "X-Sentry-Auth"}, query)
	if received.header.Get("X-Api-Key") != "" || len(response.Header.Values("Set-Cookie")) != 1 {
		test.Errorf("rule without a secret: key %q, cookies %q", received.header.Get("X-Api-Key"), response.Header.Values("Set-Cookie"))
	}
}

// The header that carried the agent token is removed without a report.
func TestAgentTokenIsNotAForeignCredential(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, recorder, false)
	testHarness := newHarness(test, credentialServices(upstreamPort(upstream)), harnessOptions{roots: roots})
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/strict/x"), nil)
	request.Header.Set("Authorization", "Bearer "+testHarness.tokens["a"])
	if response, body := testHarness.send(request, ""); response.StatusCode != http.StatusOK {
		test.Fatalf("status %d: %s", response.StatusCode, body)
	}
	if received := recorder.recorded(); len(received) != 1 || received[0].header.Get("Authorization") != "" {
		test.Fatalf("upstream: %+v", received)
	}
	if strings.Contains(testHarness.logs.String(), "credential_dropped") {
		test.Errorf("agent token reported as a credential: %s", testHarness.logs.String())
	}
}

// Without the line about a dropped credential the request is refused.
func TestDroppedCredentialFailsClosed(test *testing.T) {
	recorder := &recordingHandler{}
	upstream, roots := tlsUpstream(test, recorder, false)
	brokenLog := &failingWriter{}
	testHarness := newHarness(test, credentialServices(upstreamPort(upstream)), harnessOptions{roots: roots, extraLogOutput: brokenLog})
	brokenLog.setFail(true)
	request, _ := http.NewRequestWithContext(test.Context(), http.MethodGet, testHarness.proxyURL(upstream, "/strict/x"), nil)
	request.Header.Set("Cookie", "session=of-another-account")
	if response, _ := testHarness.send(request, "a"); response.StatusCode != http.StatusServiceUnavailable {
		test.Fatalf("status %d", response.StatusCode)
	}
	if received := recorder.recorded(); len(received) != 0 {
		test.Fatal("forwarded although the security line could not be written")
	}
}

func TestCredentialNames(test *testing.T) {
	for _, name := range []string{"Authorization", "Cookie", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Private-Token", "Job-Token", "Deploy-Token",
		"X-Auth-Token", "X-Auth-Key", "X-Amz-Security-Token", "X-Vault-Token", "Dd-Api-Key", "Dd-Application-Key", "X-Functions-Key",
		"X-Client-Secret", "X-Registry-Auth", "X-Csrf-Token", "X-Authorization", "X-Emby-Authorization", "Authorisation", "Authentication",
		"X-Sentry-Auth", "X-Auth", "X-Auth-Email", "X-Goog-Authuser", "X-Author-Auth", "X-Access-Key", "Accesskey", "X-Master-Key"} {
		if !isCredentialHeader(name) {
			test.Errorf("%s is not seen as a credential", name)
		}
	}
	for _, name := range []string{"Idempotency-Key", "Sec-Websocket-Key", "Sec-Websocket-Protocol", "Content-Type", "Accept", "User-Agent",
		"Anthropic-Version", "Anthropic-Beta", "Openai-Organization", "X-Stainless-Retry-Count", "X-Github-Api-Version", "X-Goog-Api-Client",
		"X-Author", "X-Authored-By", "Authority", "Npm-Auth-Type"} {
		if isCredentialHeader(name) {
			test.Errorf("%s is seen as a credential", name)
		}
	}
}

// An upstream that splits a query at ";" finds a credential there too.
func TestCredentialsBehindSemicolon(test *testing.T) {
	policy := newCredentialPolicy(&config.Rule{
		Inject:             []config.Inject{{Kind: config.InjectHeader, Name: "Authorization"}},
		Secrets:            []*secret.Value{secret.New("up", []byte("a-value-nobody-sends"))},
		ForwardCredentials: config.ForwardCredentials{Query: []string{"sig"}},
	})
	_, _, forwarded, dropped := policy.clientCredentials(http.Header{}, "a=1;access_token=x&b=2;KEY=y;c=3&d=4;sig=z", "Proxy-Authorization")
	if forwarded != "a=1&b=2;c=3&d=4;sig=z" || !slices.Equal(dropped, []string{"?access_token", "?key"}) {
		test.Errorf("forwarded %q, dropped %q", forwarded, dropped)
	}
}

func TestSubprotocolCredentials(test *testing.T) {
	loaded := []*secret.Value{secret.New("up", []byte("a-value-nobody-sends"))}
	secretRule := &config.Rule{Inject: []config.Inject{{Kind: config.InjectHeader, Name: "Authorization"}}, Secrets: loaded}
	policy := newCredentialPolicy(secretRule)
	long := "bearer." + strings.Repeat("x", maximumSubprotocolLength)
	header := http.Header{}
	header.Add(subprotocolHeader, "graphql-transport-ws, "+long)
	header.Add(subprotocolHeader, "v1")
	dropHeaders, subprotocols, _, dropped := policy.clientCredentials(header, "", "Proxy-Authorization")
	if !slices.Equal(dropHeaders, []string{subprotocolHeader}) || !slices.Equal(subprotocols, []string{"graphql-transport-ws", "v1"}) || !slices.Equal(dropped, []string{subprotocolHeader}) {
		test.Errorf("long entry: drop %q, keep %q, report %q", dropHeaders, subprotocols, dropped)
	}

	// Short entries only: the header is not touched.
	header = http.Header{}
	header.Add(subprotocolHeader, "graphql-transport-ws, v1")
	if dropHeaders, subprotocols, _, dropped = policy.clientCredentials(header, "", "Proxy-Authorization"); len(dropHeaders)+len(subprotocols)+len(dropped) != 0 {
		test.Errorf("short entries: drop %q, keep %q, report %q", dropHeaders, subprotocols, dropped)
	}

	// A rule that injects the subprotocol replaces the header anyway.
	injecting := newCredentialPolicy(&config.Rule{Inject: []config.Inject{{Kind: config.InjectWebSocketSubprotocol, Name: subprotocolHeader}}, Secrets: loaded})
	header = http.Header{}
	header.Add(subprotocolHeader, long)
	if dropHeaders, _, _, dropped = injecting.clientCredentials(header, "", "Proxy-Authorization"); len(dropHeaders)+len(dropped) != 0 {
		test.Errorf("injected subprotocol: drop %q, report %q", dropHeaders, dropped)
	}
}
