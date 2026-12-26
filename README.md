# secretkeeper
Egress proxy for coding agents that injects credentials into outgoing requests, so the agent never sees them.

> **Status:** early, not yet used in production. Configuration format and log fields may still change.

## Idea
A coding agent (Claude Code, OpenCode, …) can be turned against its user through prompt injection. Anything the agent process can read, the model can read and leak. secretkeeper keeps API keys and tokens out of the agent's reach:

- The agent only holds a per-agent proxy token (`skp_…`), worthless without network access to the proxy.
- Clients point their base URL at secretkeeper (`http://secretkeeper:8080/https/api.example.com/443/…`); secretkeeper opens its own verified TLS connection upstream and injects the real credential.
- Every secret is bound to the targets its rule allows: host, port, method and path. Default deny.
- git over HTTPS is understood: repository allowlist, fetch on/off, allowed push refs.
- Private upstream addresses are blocked unless a rule allows exactly that address.
- Optional fallback for tools that only know `HTTPS_PROXY`: `CONNECT` tunnels without secrets, off unless an allow list is configured.
- Structured logs with classes and stable event codes; secret values are never logged.

No TLS interception, no custom CA.

**Threat model:** the agent itself is the attacker. It can send any request to the proxy, with any header, path or body. secretkeeper guarantees that no secret value reaches the agent, that a secret only goes to the normalized target of its rule over verified TLS, that an agent can only use its own rules, and that nothing is forwarded without a matching rule. It does not prevent misuse *within* a rule: whatever a token allows, the agent can do. Cut tokens narrowly and restrict methods and paths. What the setup has to provide besides is listed in "Around the proxy".

## Quick start
```sh
$> secretkeeper token                       # once per agent
token: skp_…                             # goes to the agent (e.g. ANTHROPIC_API_KEY)
token_sha256: 3f…                       # goes to config.yaml
$> secretkeeper check -config config.yaml   # validate
$> secretkeeper serve -config config.yaml
```

A minimal configuration:
```yaml
version: 1
agents:
  dev:
    token_sha256: "3f…"
    sources: [10.89.1.10]             # the agent container's address; without it the token works from anywhere
    max_concurrent_requests: 32       # optional, default 64
    max_requests_per_minute: 600      # optional, default 300
services:
  - name: anthropic
    agents: [dev]
    target: https://api.anthropic.com:443
    secret: /run/secrets/anthropic    # file with the real key
    inject:
      - header: x-api-key
        value: "{secret}"
    methods: [POST]
    paths: [/v1/messages, /v1/messages/count_tokens]
```

The full example with Gitea, GitHub, GitLab, Azure DevOps and egress is [`config.example.yaml`](config.example.yaml). [`schema.json`](schema.json) gives editor completion (`# yaml-language-server: $schema=./schema.json`); secretkeeper itself checks more strictly.

## Proxy URL scheme
```
http://<proxy>/<scheme>/<host>/<port>/<path>?<query>
```
`scheme` is `https` or `wss` (`http`/`ws` only without secrets), the port is mandatory. Before matching, the target is normalized; anything ambiguous is rejected rather than cleaned up: userinfo, percent-encoded host characters, non-canonical IPs (`127.1`), dot segments (also encoded, `%2e%2e`), empty segments, ports with leading zeros. The query is forwarded unchanged.

The agent token is accepted in `Proxy-Authorization` (`Bearer`, or `Basic` with the token as user or password), `x-api-key`, `Authorization`, `x-goog-api-key` or `api-key`, in this order: the proxy's own header, then the headers in which API clients send their key. With `sources`, an agent's token only works from those addresses (`security.source_mismatch` otherwise); `check` warns about agents without it, because the token then works for whoever reads it. The header that carried it is removed, and every header value containing something shaped like a `skp_` token is dropped before forwarding. Tokens the agent writes into the query or body are not touched.

Method and path override headers (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`) are removed, because some upstream frameworks would apply them after the rule check. `Upgrade` is only allowed as `websocket`, and only on a rule with `websocket: true` (`security.upgrade_denied` otherwise): after the upgrade secretkeeper passes bytes through without reading them, so nothing of a WebSocket is scanned for secrets, and a rule has to ask for that. The proxy URL may then say `wss` or `https`: clients that derive the WebSocket URL from an HTTP base URL keep `https`, and a rule for an `https` target covers `wss` anyway.

Each agent may have at most `max_concurrent_requests` requests open at the same time (default 64, set per agent); open streams, WebSockets and `CONNECT` tunnels count until they close. Beyond that the proxy answers `429` with `Retry-After`.

Each agent may send `max_requests_per_minute` requests (default 300, set per agent): that many at once, and the allowance refills evenly at that rate, five per second with the default. Every request with a valid token counts, a denied one too, and a tunnel once. Beyond it the answer is `429` as well, and `Retry-After` says after how many seconds the next request fits. The default is several times what the loop of a coding agent sends. Raise it for an agent that needs more: a package installation from a private registry through proxy URLs sends thousands of requests in a minute (through `CONNECT` it counts once per tunnel). The rate bounds what a loop of allowed requests costs on a paid API and how fast it fills the audit log (see "Keep the audit trail").

The proxy port holds at most `listen.max_connections` connections at the same time (default 1024). Inbound is HTTP/1.1, so every open request, stream, WebSocket, tunnel and idle keep-alive connection is one; further connections wait until one closes. One source address may hold `listen.max_connections_per_source` of them (default: a quarter). A connection beyond that is reset at once and logged as `security.connection_limit`, so a single container cannot take every slot without ever sending a token. Raise both for many agents, and the second one where agents share an address. Every forwarded request needs two file descriptors; `serve` warns when the limit of the process (`ulimit -n`) is too low for the setting.

## Configuration
Global: `version`, `listen`, `log`, `agents`, `egress`. Everything about a service is in one block:

| Field | Service | Rule | Meaning |
|---|---|---|---|
| `name` | ✓ | ✓ | required; logged as `service/rule` |
| `agents` | ✓ | ✓ | agents that may use it |
| `target` / `targets` | ✓ | ✓ | `scheme://host:port`, host exact, `*.domain` or `**.domain` |
| `secret` / `secrets` | ✓ | – | path to a secret file or `env:NAME`; several: `secrets: {api: …}` used as `{secret.api}` |
| `allow_short_secret` | ✓ | – | accept secrets shorter than 20 bytes, see "Secret files" |
| `inject` | ✓ | ✓ | what is injected; `inject: []` explicitly injects nothing |
| `private_cidrs` | ✓ | ✓ | private target addresses that are allowed |
| `ca_file` | ✓ | ✓ | PEM file with the CAs for this target instead of the system roots |
| `methods`, `paths` | ✓¹ | ✓ | allowed methods (`["*"]` for all) and paths |
| `git` | ✓¹ | ✓ | `repos`, `fetch`, `push_refs`, `push_options` |
| `rules` | ✓ | – | list of rules |
| `rewrite_responses` | ✓ | ✓ | rewrite `Location`/`Link` into proxy form (default `true`) |
| `log_path` | ✓ | ✓ | `full` (default) or `prefix`: log only the matched pattern |
| `broad_secret` | ✓ | ✓ | required for `**` targets that inject a secret |
| `allow_encoded_slash` | ✓ | ✓ | let `*` in paths match a segment with `%2F`/`%5C` (GitLab `projects/group%2Fproject`) |
| `forward_credentials` | ✓ | ✓ | credentials of the client that pass although the rule injects a secret, see "Credentials of the client" |
| `websocket` | ✓ | ✓ | lets a request of the rule become a WebSocket (default `false`); its frames are not scanned for secrets. A `wss` or `ws` target needs it |

¹ Simple form: a service without `rules` can carry `methods`/`paths`/`git` itself and is its own only rule. Rules inherit `agents`, `target(s)`, `inject`, `private_cidrs`, `ca_file`, `rewrite_responses`, `log_path`, `broad_secret`, `allow_encoded_slash`, `forward_credentials` and `websocket` from their service.

**Strict loading.** YAML 1.2 values only (`yes`/`no`/`on`/`off` must be quoted), unknown fields, anchors, aliases, tags, merge keys, duplicate keys and keys without a value (`inject:`; write `inject: []`) are errors, and so is a service without any grant. `TRACE` and `TRACK` are not allowed in `methods` and never forwarded: they echo the injected secret back. Any problem rejects the whole file, and secretkeeper does not start.

**Hosts.** `*.example.com` matches exactly one label in front, `**.example.com` one or more, neither matches `example.com` itself. Wildcards are only allowed as the whole first label and never directly above a public suffix (`*.com`, `*.github.io` are rejected).

**Paths.** A trailing `/` makes a prefix (`/api/v1/` matches everything below, not `/api/v1` itself), `*` matches exactly one segment (`%2A` is a literal asterisk). Paths are matched decoded, segment by segment; `%2F` stays inside its segment and reaches the upstream unchanged. An upstream that decodes the path sees it as a separator, so `*` does not match a segment with `%2F` or `%5C` unless the rule sets `allow_encoded_slash: true`. Requests with bytes in the path that Go would escape again (`{`, `|`, `"`, space, non-ASCII) are refused: they could turn `%2F` into `/` on the way out. Git requests are recognized also behind an encoded slash (`repo.git%2Fgit-receive-pack`) and at the host root.

**Precedence.** Matching has two steps. First the host: among the agent's rules whose target matches (scheme, port, host), only the most specific host level counts: exact host before `*` before `**`, then more fixed labels (`**.eu.example.com` before `**.example.com`). Then the path: among the rules of that level, the most specific path or repository pattern wins. A host with rules of its own is decided by them alone; a wildcard rule never adds methods, paths or a different secret to it. With `api.example.com` allowing `GET /v1/` and `**.example.com` allowing more, a `DELETE` on `api.example.com` is denied (`reason: host_shadowed`). Rules of other agents never shadow. `secretkeeper check` lists every such shadowing as a warning. Two rules that could match one request equally (same agent and target, equally specific path or repository patterns that overlap, such as `/repos/*/issues` and `/repos/acme/*`, with overlapping methods) are a load error.

**Hosts shadow, paths do not.** Below the host level, rules only add: a request passes when any rule of that host level allows it, and the most specific pattern only decides which rule, and so which secret, handles a request that several allow. A narrower path with fewer methods, or a repository pattern without `push_refs`, takes nothing away from a broader rule on the same host. With `org/*` (fetch and push) and `org/protected` (fetch only), a push to `org/protected` passes through the first rule. To keep something out, do not grant it broadly: list the paths or repositories that may be written. Two things are up to the rule that handles a request alone. The refs of a push, because a rule that allows pushing at all decides alone: with `org/*` (`refs/heads/*`) and `org/tools` (`refs/heads/agent/*`), pushes to `org/tools` are held to the second list. And a WebSocket: it opens only if that rule has `websocket: true`, whatever a broader rule says. `secretkeeper check` warns wherever a broader rule still allows something on the paths or repositories of a narrower rule that the narrower rule does not grant itself: other methods, or push next to fetch. If that is meant, grant it in the narrower rule too (`GET /notes/` and `GET, PUT /notes/agent/` rather than `PUT /notes/agent/`): the warning stops, and each rule says what holds on its paths.

**Inject.**

| Kind | Example | Behaviour |
|---|---|---|
| `header` | `{header: Authorization, value: "Bearer {secret}"}` | removes every client value, then sets it; `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Proxy-*` cannot be injected |
| `query` | `{query: token, value: "{secret}"}` | removes the parameter (case-insensitive), then appends it |
| `ws_subprotocol` | `{ws_subprotocol: "bearer.{secret}"}` | sets `Sec-WebSocket-Protocol` (the WebSocket itself needs `websocket: true` on the rule) |
| `basic` | `{basic: {user: x-access-token, password: "{secret}"}}` | sets `Authorization: Basic …` |

Never into request bodies or websocket frames: on hosts where the agent writes content (issues, comments), that would publish the token.

**Credentials of the client.** A rule that injects a secret sends that credential and no other. Which of two credentials counts is up to the upstream; where the client's own wins, the allowed host leads into an account the rule never meant, and the access line still names the rule. So on such a rule these are removed before forwarding:
- request headers named `Authorization`, `Cookie`, `X-Registry-Auth`, `X-JFrog-Art-Api`, `Ocp-Apim-Subscription-Key`, `X-Functions-Key` or `DD-Application-Key`, and every header whose name contains `token`, `api-key`, `apikey`, `api_key`, `x-auth-`, `secret`, `password`, `passwd` or `credential` (`Private-Token`, `X-Api-Key`, `X-Goog-Api-Key`, `X-Auth-Token`, …);
- the query parameters `access_token`, `private_token`, `job_token`, `token`, `auth_token`, `oauth_token`, `api_key`, `apikey`, `api-key`, `key`, `password`, `client_secret`, `sig`, `X-Amz-Signature`, `X-Amz-Security-Token` and `X-Goog-Signature` (whole names, any case: `page_token` stays);
- entries of `Sec-WebSocket-Protocol` longer than 40 characters (tokens such as `bearer.<token>`; protocol names are shorter);
- `Set-Cookie` in the response: a session opened with the injected secret is a credential secretkeeper does not know and cannot mask later.

What the rule injects itself is not affected. `forward_credentials` lists what passes anyway: header names, `?name` for a query parameter, `Set-Cookie` for cookies of the upstream, for example `forward_credentials: [Cookie, Set-Cookie, "?key"]`. Each request with something dropped is logged as `security.credential_dropped` with the names, never the values. Rules without a secret forward everything. The request body is not inspected: an upstream that also reads credentials from form or JSON fields (GitLab accepts `private_token` there) still gets them.

**git.** `GET …/info/refs?service=git-upload-pack` and `POST …/git-upload-pack` need `fetch: true`; pushes need a matching `push_refs` entry for every ref the push updates (read from the pkt-lines at the start of the body). Smart-HTTP requests are only ever allowed by `git` rules, never by a broad `methods`/`paths` rule. Force pushes are not detected; use branch protection on the forge for that.

Push options (`git push -o …`) are refused unless the rule lists them in `push_options`: the exact text, or text ending in `*` for any rest, for example `push_options: [ci.skip, "topic=*"]`. Forges act on them, so the refs alone do not say what a push does: GitLab creates merge requests and sets them to merge, sets CI variables and skips its secret push protection from push options; Gitea changes the visibility of a repository. A push that cannot be read is refused as well: a compressed body (any `Content-Encoding` but `identity`), a push certificate, malformed commands.

**Egress (fallback, off by default).** `CONNECT` tunnels without secrets for tools that only know `HTTPS_PROXY`. Without an `egress` block, or with `default: deny` (the default) and no `allow` list, every `CONNECT` is refused. A tunnel stays TLS end to end, so secretkeeper only sees and checks host and port: no path rules, no URL in the log, any data can leave to an allowed host, and an allowed host on a CDN can front for other sites on it (the HTTP `Host` inside TLS is not visible). Keep the allow list short, avoid big CDN domains, and prefer the proxy URL form wherever a client takes a base URL and writes no URLs into files (package managers are the exception, see "Package managers"). `default: allow` is an open door and warns at load. Patterns like `target` hosts, port 443 unless given (`example.com:8443`). `allow` and `deny` apply to every agent; lists under `egress.agents.<name>` (`allow`, `deny`) apply to that agent alone, in addition. Put a host there when one agent needs it: with a shared list every agent can tunnel to every host any agent needs, and the zones are only separate for secrets. Always denied: private addresses and hosts that have a service rule, which must use the proxy URL form. **The tunnel carries only TLS to the named host:** before a byte goes upstream, secretkeeper reads the client's first message (at most 10 s, 64 KiB). It must be a TLS ClientHello whose server name (SNI) is the `CONNECT` host; for an IP target the SNI is empty. Otherwise the tunnel is closed after the `200`: `not_tls` (SSH, plain HTTP, silence), `sni_mismatch` (domain fronting, a tunnel to one host used for another), `ech` (Encrypted ClientHello with an outer name that is not the host, which hides the real name). An ECH extension with the host as outer name (GREASE, or ECH whose public name is the host) passes. This checks the name the client asks for, not the data inside. A tunnel without traffic in either direction for 5 minutes (`listen.tunnel_idle_seconds`) is closed: it holds a slot of `max_concurrent_requests`.

**Secret files** are read with symlinks followed (podman secrets), at most 64 KiB, one trailing line end removed; CR, LF or NUL inside are errors. A secret shorter than 20 bytes is an error: every response is scanned for every secret, so an agent that gets a text echoed back by an allowed host learns from the `[REDACTED:<name>]` marker whether that text is a loaded secret. That is harmless for a random key and a real oracle for a short or human-chosen one (a password, a PIN). Use random values; where an upstream only issues short ones, the service accepts them with `allow_short_secret: true` and `check` warns. Short values also mask unrelated text that happens to contain them.

**Secrets from the environment:** `secret: env:ANTHROPIC_KEY` reads the variable instead of a file, with the same checks; unset or empty is an error. `secretkeeper serve` removes these variables from its environment after loading. Files are preferable: environment variables show up in `podman inspect`, compose files and `.env` files, and the kernel keeps the start environment readable in `/proc/<pid>/environ` for the same user. A file literally named `env:…` is written `./env:…`.

**No reload.** The configuration, secret files and CA files are read once at start. Changes, including a revoked agent token or a rotated secret, take effect after a restart (`podman restart secretkeeper`); run `secretkeeper check` first. A restart cuts every stream that is still open after `listen.shutdown_seconds` (default 10); with many agents, raise it so that running requests finish, and give the container at least as long to stop (`stop_grace_period`, `podman stop -t`). There is no management API: the files are the only source of the configuration.

## Responses
- Absolute and root-relative URLs in `Location`, `Content-Location` and `Link` are rewritten into proxy form when one of the agent's rules reaches the target; injected query parameters are removed from them.
- Every response is scanned for every loaded secret, also on rules without a secret, in several encodings (raw, base64, base64url, hex, URL and JSON escaping, and `user:password` of basic auth); matches are replaced with `[REDACTED:<name>]`. This covers header values, header names (such headers are dropped), trailers and bodies of every type except known binary ones (git packs, images, audio, video, fonts, archives, PDF, container layers); `application/octet-stream`, unknown, missing and repeated content types are scanned. The proxy asks the upstream for gzip, decompresses it and sends the body decoded; a scanned body with another encoding is refused. `Range` and `If-Range` are not forwarded, so a secret cannot be fetched in pieces shorter than a pattern.
- Scanning streams: everything up to the last line break is passed on at once, so line-based streams (SSE, NDJSON) are not delayed. The end of an unfinished line waits for the next data or the end of the body: a secret could continue there. How much waits depends only on line breaks and lengths, never on whether the bytes look like a secret; otherwise the sizes of the chunks would tell the agent how much of a guess was right.
- All secrets are searched in one pass, so a response costs the same with one secret loaded or with a thousand ([`bench/README.md`](bench/README.md)). The time of a scan is not constant, but what it can show is bounded. An agent that gets its own text returned can find out whether some loaded secret, in one of the encodings, begins with four bytes of its choice (that reaches the first five bytes of a secret), and how far a text follows a start that three or more secrets have in common, up to the first byte in which they differ (the prefix of a vendor's keys). From there on a comparison is all or nothing over 64 bytes: the time never tells how many bytes of a guess were right.
- On rules that inject a secret, `Set-Cookie` is removed unless the rule lists it in `forward_credentials`.
- Informational responses (`100`, `103`) are not passed on; their headers would bypass the masking. WebSocket frames after `101` are not scanned, which is why a WebSocket only opens on a rule with `websocket: true`.
- Responses have no total timeout, streams may run for hours. What ends them is silence: the upstream gets `listen.response_idle_seconds` (default 900, a quarter of an hour) for the response header and may be silent for as long in the middle of a body; then the response is cut (`upstream.timeout`, `reason: idle`) and the agent's slot is free again. An LLM request without streaming sends nothing until the answer is complete, so do not set it below the longest answer you expect. A WebSocket without traffic in either direction for `listen.tunnel_idle_seconds` (default 300) is closed, like a tunnel.
- The proxy never follows redirects itself.

## Limits: what the upstream can leak
secretkeeper itself never puts a secret anywhere but the configured header, query parameter, subprotocol or basic auth: `{secret}` is only expanded in the configuration, never in what the agent sends, and the request is re-framed upstream (conflicting `Content-Length`/`Transfer-Encoding` are refused), so request smuggling cannot make the upstream swallow an injected header into a body. Both are covered by tests. The upstream service can still hand a secret back indirectly:
- **Stored requests.** A service that stores headers or full URLs where the agent can read them later (webhook or request logs, error reports, request inspectors) stores the secret. Query injection is the most exposed: URLs end up in logs, pagination links and error messages, and some frameworks merge query parameters into form bodies. Prefer header injection.
- **Unmasked read-back.** Masking covers the listed encodings, not the binary content types above, WebSocket frames or other transformations (split, archived, encrypted, HTML entities, UTF-16). If a service stores the secret, the agent can usually fetch it in such a form.
- **New credentials.** With the injected secret the agent can create or rotate credentials (for example GitLab `POST /personal_access_tokens/self/rotate`, deploy keys, OAuth applications). The new value is unknown to secretkeeper and reaches the agent unmasked. Never allow token or key management paths, and issue tokens without those permissions.
- **Other secrets the service holds.** What an allowed read returns is the agent's, and it is not masked unless it is a secret loaded here. See "Read rules on forge APIs" below.

## Around the proxy
secretkeeper decides what passes through it. That nothing passes around it, and that an allowed request brings back nothing the agent should not have, is up to the setup:

- **One way out.** The agent containers are in an `internal` network, and secretkeeper is the only member with a route out. `mise run check-isolation` sets up such a network with podman and tries the other ways from a test agent: routes and direct connections over IPv4 and IPv6, DNS to an outside server, external names through the network's own DNS (data leaves in the queries), ICMP, cloud metadata, open ports on the gateway, the container engine socket. Run it on the host that runs the agents: until it passes there, "no other way out" is an assumption.
- **One network per zone.** Containers in one network reach each other directly, and the proxy port is plain HTTP. Agents that share a network can pass data to each other without the proxy, and one that has `NET_RAW` or `NET_ADMIN` can read the tokens of the others from the network and take their addresses, which defeats `sources`. Give agents that must not act for each other a network each, as in [`deploy/compose.example.yaml`](deploy/compose.example.yaml), keep `cap_drop: [ALL]` on every agent container, and set `sources` for every agent.
- **No credential in the agent container** other than the agent token. What the agent process can read needs no proxy to leak: API keys in environment variables and `.env` files, git credential helpers and tokens in remote URLs, a mounted home directory, the login files of a harness (a sign-in that renews itself is the usual case), SSH keys or a forwarded SSH agent, cloud credentials, the container engine socket.
- **Read rules on forge APIs.** `GET` on a whole API reads whatever the token can read, and a forge keeps more than code there: file contents and archives of every repository the token sees, whatever `git.repos` says (Gitea `/raw/` and `/archive/`, GitHub `/contents/`, GitLab `/repository/files/`), CI/CD variables with their values (GitLab `/projects/:id/variables`), job logs and artifacts, webhook settings, the secrets a secret scanner found (GitHub `/secret-scanning/alerts`). secretkeeper does not know these values, so they reach the agent unmasked. Issue the token with the least rights (never an administrator's, read-only where the agent only reads, limited to the repositories it works on), and list the paths the agent needs, as [`config.example.yaml`](config.example.yaml) does.
- **CI on agent branches.** An agent that may push `refs/heads/agent/*` writes the workflow files of that branch. A forge that runs them on push with repository or organization secrets hands those secrets to the agent, in a job that runs outside the agent's network. Limit secrets and runners to protected branches, or require an approval before a workflow runs on an agent branch. The same goes for everything else that acts on a push: deploy hooks, preview environments, push options (`push_options`).
- **Data leaves where the agent may write.** No secret passes secretkeeper, but everything else the agent can read (the code, the conversation, what it fetched with an injected token) can leave through any write a rule allows: an issue, a comment, a push, a prompt to an LLM API. Those at least are logged. Through a `CONNECT` tunnel it leaves unseen: every allowed host that takes uploads from an account of the agent's own is a way out (package registries accept publishes; the Go module proxy fetches whatever module path the agent names, from any host). Leave `egress` off where you can, or reach registries through the proxy URL form with `methods: [GET]` or through a read-only mirror. A helper service in the agent network with a way out of its own (a search service, an MCP server, a fetch tool) is a second exit that secretkeeper neither checks nor logs.

## Clients
Every client is set up the same way: its base URL is the proxy URL of the API, and the agent token takes the place of the API key. The real key exists in secretkeeper only. This serves API keys and long-lived tokens. A login the client renews itself (subscription and cloud sign-ins, AWS request signing, Google application default credentials, Microsoft Entra ID) would have to live in the agent container, which is what secretkeeper is there to avoid.

Claude Code was run end to end against a stub (2.1.347): one non-interactive request, which asked for no other host than its base URL. The entries for Codex CLI, OpenCode and Hermes Agent follow their documentation and were not run; check the field names against the version you use.

```bash
# Claude Code: sends the token as x-api-key
ANTHROPIC_BASE_URL=http://secretkeeper:8080/https/api.anthropic.com/443
ANTHROPIC_API_KEY=skp_…                     # the agent token
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
```
```toml
# Codex CLI, ~/.codex/config.toml (user level): sends the token as Authorization: Bearer.
# The rule needs POST /v1/responses and GET /v1/models.
model_provider = "secretkeeper"

[model_providers.secretkeeper]
name = "OpenAI through secretkeeper"
base_url = "http://secretkeeper:8080/https/api.openai.com/443/v1"
env_key = "SECRETKEEPER_TOKEN"              # environment variable with the agent token
wire_api = "responses"
```
```jsonc
// OpenCode, opencode.jsonc: an OpenAI-compatible API. For a built-in provider, set the same
// two settings under its id; the path after the port is the one of its usual base URL.
{
  "providers": {
    "gateway": {
      "name": "Gateway through secretkeeper",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {
        "baseURL": "http://secretkeeper:8080/https/llm-gateway.example.com/443/v1",
        "apiKey": "{env:SECRETKEEPER_TOKEN}",
      },
      "models": { "<model id>": {} },
    },
  },
}
```
```yaml
# Hermes Agent, ~/.hermes/config.yaml
providers:
  anthropic:
    api: http://secretkeeper:8080/https/api.anthropic.com/443
    key_env: SECRETKEEPER_TOKEN             # environment variable with the agent token
    transport: anthropic_messages           # or chat_completions with a base URL ending in /v1
model:
  default: <model id>
  provider: custom:anthropic
```
```ini
# ~/.gitconfig
[url "http://secretkeeper:8080/https/git.example.com/443/"]
    insteadOf = https://git.example.com/
[http "http://secretkeeper:8080/"]
    extraHeader = Proxy-Authorization: Bearer skp_…
```
```bash
# CONNECT for tools without a base URL setting (package managers), only with an egress allow list
HTTPS_PROXY="http://agent:${AGENT_TOKEN}@secretkeeper:8080"   # AGENT_TOKEN=skp_…
NO_PROXY=secretkeeper
```

What to know per client:
- **Claude Code:** the domain check of its WebFetch tool goes to `api.anthropic.com` directly and fails in an isolated network; `skipWebFetchPreflight` in its settings turns the check off.
- **Codex CLI:** with a provider entry as above it keeps to HTTP. Its built-in OpenAI provider (`openai_base_url`) tries a WebSocket on `/v1/responses` first: give it a rule with `GET` on that path and `websocket: true`, or it gets `403` there. WebSocket frames are not scanned for secrets.
- **Gemini and Azure OpenAI clients** send the key as `x-goog-api-key` and `api-key`; the token is accepted in both, and the rule injects the real key into the same header.
- **Hermes Agent** also has a messaging gateway and tool backends with hosts of their own. A Telegram bot token is part of the URL path, where secretkeeper cannot inject.
- **Any client:** what it sends besides the API key is its own: a rule that injects a secret drops other credentials (see "Credentials of the client").

## Package managers
Package managers go through `CONNECT` with an egress allow list. The proxy URL form is the stricter path in general, but it does not fit them well:
- **Lockfiles:** npm (`package-lock.json`), uv (`uv.lock`) and pip-tools write the URLs they fetched from into the lockfile. Through the proxy URL form these would be `http://secretkeeper:8080/…` URLs that fail everywhere else. Through `CONNECT` the tools see the real URLs and the lockfiles stay portable.
- **Second hosts:** several registries serve metadata from one host and files from another (PyPI: `pypi.org` and `files.pythonhosted.org`) or redirect to a CDN. secretkeeper rewrites redirects but not links inside response bodies.

**Setup.** In `config.yaml`, uncomment the `egress` block of [`config.example.yaml`](config.example.yaml) and delete the ecosystems you do not use. It lists the hosts for JavaScript, Python, Go, Rust, Java/Kotlin, Ruby, PHP and .NET. In the agent container, set `HTTPS_PROXY` and `NO_PROXY` as above. A host that is still missing, typically a redirect target, is logged as `security.egress_denied` with `reason: not_allowed` and its name. Add it if you trust it.

| Ecosystem | Tools | Proxy setting | Notes |
|---|---|---|---|
| JavaScript | npm, pnpm, yarn | `HTTPS_PROXY` | |
| Python | pip, uv, poetry | `HTTPS_PROXY` | |
| Go | go | `HTTPS_PROXY` | set `GOPROXY=https://proxy.golang.org` without `,direct`: direct downloads go to the forges (GitHub etc.), which are not in the list |
| Rust | cargo, rustup | `HTTPS_PROXY` | git dependencies need their forge |
| Java, Kotlin | Maven, Gradle | **not** `HTTPS_PROXY` | Maven: `<proxy>` in `~/.m2/settings.xml` with `username`/`password` (token as password). Gradle: `systemProp.https.proxyHost`, `…proxyPort`, `…proxyUser`, `…proxyPassword` in `gradle.properties`. Java refuses Basic auth for tunnels unless `-Djdk.http.auth.tunneling.disabledSchemes=` is set (`MAVEN_OPTS`, `org.gradle.jvmargs`, or `JAVA_TOOL_OPTIONS`). The Gradle wrapper may redirect its download elsewhere: check the log |
| Ruby | gem, bundler | `HTTPS_PROXY` | |
| PHP | composer | `HTTPS_PROXY` | package archives mostly come from GitHub (`codeload.github.com`, `api.github.com`), see below |
| .NET | dotnet, NuGet | `HTTPS_PROXY` | |

**Hosts with a service rule** are always refused for `CONNECT`, and loading warns about such entries in `egress.allow`. If you have GitHub services with tokens (as in the example), GitHub downloads can only go through those rules, not through the egress list: Go direct mode, Composer archives, cargo git dependencies and tool installers like mise. Add the needed paths there with `inject: []` if the tool takes a base URL, or avoid the downloads.

**Tools themselves** (Node, Python, Go, Java, …): install them while building the agent image, for example with `mise install` in the Containerfile, rather than at run time. The agent then cannot fetch other binaries, and the egress list stays limited to package registries.

**Private registries** (with a token): add them as a service with the token injected and point the tool at the proxy URL form. The token stays in secretkeeper, but the tool writes the proxy URL into its lockfile, see above.

## Logging
One JSON line per event on stdout (`LOG_FORMAT=text` for development). Every line has `time`, `level`, `class`, `event`, `msg`; request lines add `request_id` (also returned to the agent as `X-Secretkeeper-Request-Id`), `source` (the address the request came from), `agent`, `rule`, `method`, `scheme`, `host`, `port`, `path`, `query_keys` (keys only), `status`, `bytes_in`, `bytes_out`, `duration_ms`, `upstream_ms`. Header values, bodies and query values are never logged, at any level.

| Class | Content | Default |
|---|---|---|
| `access` | one line per finished request | info |
| `security` | denials and suspicious events | warn |
| `upstream` | connection problems upstream | warn |
| `config` | load, warnings | info |
| `lifecycle` | start, stop | info |

`LOG_LEVEL` (or `log.level`) sets the global level, `LOG_LEVEL_<CLASS>` one class. `access` and `security` are the audit trail and cannot be raised above their default. Repeated denials are summarized after 10 per minute as `security.deny_suppressed`. Denials count together when the agent, the target, the reason and the area of the path (its first two segments) are the same, so an agent that tries one path after another leaves lines for each area; before an agent is known, the source address takes its place. The summary names what it counts (`agent` or `source`, `host`, `port`, `path_area`, `suppressed`). Repeated `security.credential_dropped` lines are summarized per agent and rule. More than 1000 different keys in a minute are counted per agent and reason (`many_keys`).

At level `debug` a class adds lines that explain what the proxy did. They name rules, reasons, counts and times and, like every other line, never a header value, a body or a query value:
- `LOG_LEVEL_SECURITY=debug`: after a `security.no_rule` line, `security.rule_trace` (same `request_id`) lists every rule of the agent with the first check it fails: `"rules":["gitea/api-read: method","gitea/git: git_only","github: host"]`. The reasons are `host`, `port` and `scheme` (no target of the rule fits), `method` and `path`, `git_only` (the rule has git grants only), `not_git`, `git_operation` and `git_repository` (a git request and a rule without git, without this operation, without this repository), and for rules that would allow the request `host_shadowed`, `less_specific` and `rule_conflict`. Rules for the host of the request come first; at most 40 are named (`checked` rules in all, `omitted` not named). `security.cookie_dropped` counts the `Set-Cookie` headers that a rule with a secret kept back.
- `LOG_LEVEL_UPSTREAM=debug`: `upstream.connection` for every forwarded request: `reused` and `idle_ms` for a connection from the pool, `dns_ms`, `connect_ms` and `tls_ms` for a new one, and the `protocol` of the answer.

| Event | Class | Meaning |
|---|---|---|
| `access.forwarded` | access | request forwarded, status from upstream |
| `access.denied` | access | request denied (details in the `security` line with the same `request_id`) |
| `access.tunneled` | access | `CONNECT` tunnel closed |
| `access.tunnel_opened` / `access.websocket_opened` | access | a tunnel or WebSocket is open: these can last for hours, and the line above with the same `request_id` is only written when they close. Without this line, no tunnel and no WebSocket (fail-closed) |
| `security.auth_missing` / `auth_invalid` / `source_mismatch` | security | no token, unknown token, token from a wrong source address |
| `security.limit_exceeded` | security | the agent has `max_concurrent_requests` requests open (`reason: concurrency_limit`) or has used up `max_requests_per_minute` (`rate_limit`, with `retry_after` in seconds); `limit` is logged |
| `security.connection_limit` | security | a connection was reset because its source address holds its share already (`listener`: `proxy` or `health`, `source`, `limit`) |
| `security.no_rule` | security | no rule allows the request (`reason: no_rule`, `rule_conflict`, `host_shadowed`: the host has rules of its own, a wildcard rule would have allowed it, or `method_not_allowed` for `TRACE`/`TRACK`) |
| `security.bad_target` | security | target not in proxy form or not normalized (`reason`: `userinfo`, `encoded_host`, `dot_segment`, `bad_port`, `bad_escape` for paths Go would escape again, …) |
| `security.ssrf_blocked` | security | target resolves to a private address without allowance |
| `security.plain_with_secret` | security | secret over `http`/`ws` |
| `security.upgrade_denied` | security | `Upgrade` other than `websocket` (`reason: upgrade_denied`), or a WebSocket on a rule without `websocket: true` (`websocket_not_allowed`) |
| `security.git_ref_denied` | security | push refused: a ref that is not allowed (`reason: ref_not_allowed`, with `ref`), a push option the rule does not list (`push_option_not_allowed`, with the name as `option`), or a body that cannot be checked (`push_encoded`, `push_unreadable`) |
| `security.credential_dropped` | security | the client sent credentials of its own to a rule that injects a secret; they were not forwarded (`names`, `count`) |
| `security.egress_denied` | security | `CONNECT` denied (`bad_port`, `bad_host`, `not_allowed`, `service_host`, `private_target`) or tunnel closed after the ClientHello (`not_tls`, `sni_mismatch`, `ech`, with `server_name`) |
| `security.metrics_denied` | security | `/metrics` refused (`no_metrics_token`, `missing_token`, `bad_token`, with `source`) |
| `security.secret_redacted` | security | a secret value was masked in a response (`secret` name and `location`) |
| `security.log_redacted` | security | the final pass removed a secret from a log line: a bug, please report |
| `security.deny_suppressed` | security | repeated denials summarized |
| `security.rule_trace` / `security.cookie_dropped` | security | debug level only, see above |
| `security.log_recovered` | security | the log is writable again after a write error |
| `upstream.tls_failed` / `timeout` / `failed` / `bad_response` / `canceled` | upstream | upstream problems, reduced to a `reason` code (`timeout` with `reason: idle`: the upstream was silent in the middle of a response for too long) |
| `upstream.connection` | upstream | debug level only, see above |
| `config.loaded` / `config.warning` | config | configuration active, non-fatal findings |
| `lifecycle.started` / `stopping` / `stopped` | lifecycle | start and stop; on a stop signal no new connections are accepted, open requests get up to `listen.shutdown_seconds` (default 10), then streams, tunnels and WebSockets are closed and each still writes its access line |

**No secrets in logs, by construction:** secrets live in a type whose every formatting method prints `[REDACTED:<name>]`; only the injecting code may reveal the value (enforced by a test). A final pass masks loaded secret values and anything shaped like an agent token in every line. The test suite runs with canary secrets and fails if one appears in any log line or response to the agent.

**Fail-closed:** if a `security` line cannot be written, the request gets a 503; while the log is not writable, nothing is forwarded.

**Keep the audit trail.** The lines on stdout are the only record, and secretkeeper cannot see what happens to them afterwards. Whatever collects them can lose them:
- **journald drops lines.** A service that logs more than 10,000 messages in 30 s loses the rest of that interval (`RateLimitBurst` and `RateLimitIntervalSec` in `journald.conf`, `LogRateLimitBurst` for one unit); journald only notes `Suppressed <n> messages from <unit>`. A request writes one line, or two when it is denied, fails upstream or opens a tunnel or WebSocket (one line when it opens, one when it closes); a secret masked in the response adds one. In 30 s an agent can so cause about three times its `max_requests_per_minute` in lines: the allowance at once plus what refills, two lines each. With the default of 300 that is 900 lines, so eleven agents stay below the limit of journald. Keep the sum over all agents below it: lower the rates or raise the limit. With Docker, the containers of one daemon share a limit.
- **Full logs delete the oldest lines.** That holds for journald (`SystemMaxUse`) and for size-capped log files. An access line has about 350 bytes: 100 MB hold some 280,000 requests, which one agent at the default rate sends in about 16 hours and ten agents in under two.

So send the lines to a log server while they are written, one that the agents cannot reach, and alert there. Every `security` line is a denial or something that should not happen; the ones to look at first are `security.secret_redacted` (an upstream returned a secret), `security.source_mismatch` (a token is used from somewhere else), `security.ssrf_blocked`, `security.egress_denied` with `sni_mismatch`, `ech` or `not_tls`, `security.git_ref_denied`, `security.limit_exceeded`, `security.connection_limit` and `security.log_redacted`. Alert as well on the note of journald about suppressed messages, and on `/readyz` failing: then the log cannot be written and nothing is forwarded.

With journald, [Grafana Alloy](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.journal/) and Loki, as in the compose example (`logging.options.tag`):
```alloy
loki.source.journal "secretkeeper" {
  matches    = "CONTAINER_TAG=secretkeeper"
  labels     = {service = "secretkeeper"}
  forward_to = [loki.write.default.receiver]
}
```
```
# LogQL: security lines of the last five minutes, by event
sum by (event) (count_over_time({service="secretkeeper"} | json | class="security" [5m])) > 0
```

## Endpoints
The health listener (`listen.health`, default `:9090`) serves `/healthz`, `/readyz` (not ready while the audit log cannot be written, the proxy then refuses every request) and `/metrics` (Prometheus text format: requests by agent, rule and status, denials by reason, redactions, dropped client credentials, open connections, streams and tunnels, refused connections, the duration of forwarded requests and the time upstreams took for their response headers as histograms without labels, connections to upstreams: open ones and how many were opened, which against the number of requests shows whether connections are reused). `/metrics` names agents, rules and secrets (never values), so it answers only loopback without a token. Anything else needs `Authorization: Bearer <token>` with the token whose hash is `listen.metrics_token_sha256` (create it with `secretkeeper token`; it must not be an agent token); without that setting, only loopback gets metrics. Refusals are 401 and logged as `security.metrics_denied`. `/healthz` and `/readyz` stay open for probes. The port takes 64 connections, 16 from one source address, and closes idle ones after 30 s. For Prometheus: `authorization: {credentials_file: /run/secrets/secretkeeper-metrics}`.

## Container
```sh
$> mise run image                # deploy/build-image.sh: localhost/secretkeeper:dev from HEAD
$> mise run check-reproducible   # binary and image are bit-identical when rebuilt
$> mise run check-artifacts      # no .git, names, e-mail addresses or home paths in the image
$> mise run check-isolation      # real podman networks: the agent only gets out through secretkeeper
```
- The image is built from `git archive` (committed files only) with all timestamps set to 0 and without the buildah version label, so the same revision gives the same image ID and the image does not record when it was built.
- The base image is pinned by digest. The runtime image is `scratch` with only the static binary and the CA certificates: no shell, no packages. It runs as UID 65532 and has a health check (`secretkeeper health`).
- [`deploy/compose.example.yaml`](deploy/compose.example.yaml) shows the intended setup: read-only root file system, all capabilities dropped, `no-new-privileges`, an init process, memory, PID and CPU limits, logs to journald under a fixed tag. Every zone of agents has an `internal: true` network of its own with secretkeeper in it, which is the only service that also has a network to the outside (see "Around the proxy").
- CI builds the image on every push but never publishes it.

## Setup tools
[mise](https://mise.jdx.dev) installs Go and the linters as pinned in `mise.toml`, and writes the git hooks:
```sh
$> mise install
```

## Check source code
```sh
$> mise run lint
$> mise run test
$> mise run bench                # benchmarks and their limits, see bench/README.md
$> mise run fuzz                 # every fuzz target for ten seconds (FUZZ_TIME=5m for longer)
# Claude Code against a stub of the Anthropic API, through the proxy (skipped without the variable)
$> SECRETKEEPER_TEST_CLAUDE="$(command -v claude)" mise exec -- go test -run TestClaudeCode -v ./internal/proxy/
```

## Build
```sh
$> mise run build
$> ./secretkeeper version
```

## Upgrading
There are no releases yet. Changes of December 2026 that need action on an existing setup:

- **Rotate the secrets** of an instance built before 2026-12-25 (commit `8127206`) if an agent you do not trust could reach it. Until then the sizes of the chunks of a streamed response could tell an agent the bytes of a loaded secret.
- A rule with a secret forwards no other credential of the client and no `Set-Cookie` of the upstream; `forward_credentials` lists exceptions.
- `git push -o …` needs `push_options` on the rule.
- A secret shorter than 20 bytes needs `allow_short_secret: true` on its service.
- One source address may hold a quarter of `listen.max_connections` (`listen.max_connections_per_source`), and an agent may send 300 requests per minute unless it sets `max_requests_per_minute`.
- A response whose upstream is silent for 15 minutes is cut; a WebSocket without traffic is closed after 5 minutes (`listen.response_idle_seconds`, `listen.tunnel_idle_seconds`).
- A WebSocket only opens on a rule with `websocket: true`; a `wss` or `ws` target without it is a load error.
- `check` warns about agents without `sources` and about everything a broader rule still allows on the paths of a narrower one. Run it before the restart.

## License
[AGPL-3.0-or-later](LICENSE)
