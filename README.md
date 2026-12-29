# secretkeeper
Egress proxy for coding agents that injects credentials into outgoing requests, so the agent never sees them.

> **Status:** early, not yet used in production. Configuration format and log fields may still change.

## Idea
Anything a coding agent can read, a prompt injection can leak. secretkeeper keeps API keys and tokens out of its reach:

- The agent holds only a per-agent proxy token (`skp_…`).
- Clients use `http://secretkeeper:8080/https/api.example.com/443/…` as base URL; secretkeeper connects upstream over verified TLS and injects the real credential.
- Every secret is bound to the host, port, methods and paths of its rule. Default deny.
- git over HTTPS: repository allowlist, fetch on/off, allowed push refs.
- Private upstream addresses are blocked unless a rule allows them.
- Optional `CONNECT` tunnels without secrets for tools that only know `HTTPS_PROXY`.
- Structured logs with stable event codes; secret values are never logged.
- No TLS interception, no custom CA.

**Threat model:** the agent is the attacker and may send anything to the proxy. Guaranteed: no secret value reaches the agent, a secret only goes to the normalized target of its rule over verified TLS, an agent only uses its own rules, nothing is forwarded without a rule. Not prevented: misuse *within* a rule. Keep tokens, methods and paths narrow, and see "Around the proxy".

## Quick start
```sh
$> secretkeeper token                       # once per agent
token: skp_…                             # goes to the agent (e.g. ANTHROPIC_API_KEY)
token_sha256: 3f…                       # goes to config.yaml
$> secretkeeper check -config config.yaml   # validate
$> secretkeeper serve -config config.yaml
```

```yaml
version: 1
agents:
  dev:
    token_sha256: "3f…"               # or env:NAME, read from the environment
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

Full example: [`config.example.yaml`](config.example.yaml). Editor completion: [`schema.json`](schema.json) (`# yaml-language-server: $schema=./schema.json`); secretkeeper itself checks more strictly.

## Proxy URL scheme
```
http://<proxy>/<scheme>/<host>/<port>/<path>?<query>
```
- **Scheme:** `https` or `wss`; `http`/`ws` only without secrets. The port is mandatory, the query is forwarded unchanged.
- **Ambiguous targets are rejected**, not cleaned up: userinfo, percent-encoded host characters, non-canonical IPs (`127.1`), dot segments (also `%2e%2e`), empty segments, ports with leading zeros.
- **Agent token:** accepted in `Proxy-Authorization` (`Bearer`, `token` as Gitea clients send it, or `Basic` as user or password), `x-api-key`, `Authorization`, `x-goog-api-key`, `api-key`, in this order. The header that carried it is removed, and so is every header value shaped like a `skp_` token. Query and body are not touched.
- **`sources`:** the token only works from these addresses (`security.source_mismatch`). `check` warns about agents without it.
- **Removed headers:** `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`; frameworks apply them after the rule check.
- **`Upgrade`:** only `websocket`, and only on a rule with `websocket: true` (`security.upgrade_denied`), because WebSocket frames are not scanned for secrets. The proxy URL may say `wss` or `https`.

| Limit | Default | Counts | Beyond it |
|---|---|---|---|
| `max_concurrent_requests` (agent) | 64 | open requests, streams, WebSockets, tunnels | `429` with `Retry-After` |
| `max_requests_per_minute` (agent) | 300 | every request with a valid token, denied ones too, a tunnel once; that many at once, refilled evenly | `429` with `Retry-After` |
| `listen.max_connections` | 1024 | connections on the proxy port; inbound is HTTP/1.1, so one per open request | waits |
| `listen.max_connections_per_source` | a quarter | connections of one source address | reset, `security.connection_limit` |

- Raise `max_requests_per_minute` for an agent that installs packages through proxy URLs (thousands of requests a minute).
- Raise the connection limits for many agents, and the second where agents share an address.
- A forwarded request needs two file descriptors; `serve` warns when `ulimit -n` is too low.

## Configuration
Global: `version`, `listen`, `log`, `agents`, `egress`. Per service:

| Field | Service | Rule | Meaning |
|---|---|---|---|
| `name` | ✓ | ✓ | required; logged as `service/rule` |
| `agents` | ✓ | ✓ | agents that may use it |
| `target` / `targets` | ✓ | ✓ | `scheme://host:port`, host exact, `*.domain` or `**.domain` |
| `secret` / `secrets` | ✓ | – | secret file or `env:NAME`; several: `secrets: {api: …}`, used as `{secret.api}` |
| `allow_short_secret` | ✓ | – | accept secrets shorter than 20 bytes, see "Secrets" |
| `inject` | ✓ | ✓ | what is injected; `inject: []` injects nothing |
| `private_cidrs` | ✓ | ✓ | private target addresses that are allowed |
| `ca_file` | ✓ | ✓ | PEM file with the CAs for this target instead of the system roots |
| `methods`, `paths` | ✓¹ | ✓ | allowed methods (`["*"]` for all) and paths |
| `git` | ✓¹ | ✓ | `repos`, `fetch`, `push_refs`, `push_options` |
| `rules` | ✓ | – | list of rules |
| `rewrite_responses` | ✓ | ✓ | rewrite `Location`/`Link` into proxy form (default `true`) |
| `log_path` | ✓ | ✓ | `full` (default) or `prefix`: log only the matched pattern |
| `broad_secret` | ✓ | ✓ | required for `**` targets that inject a secret |
| `allow_encoded_slash` | ✓ | ✓ | let `*` in paths match a segment with `%2F`/`%5C` (GitLab `projects/group%2Fproject`) |
| `forward_credentials` | ✓ | ✓ | client credentials that pass although the rule injects a secret, see "Credentials of the client" |
| `websocket` | ✓ | ✓ | allow WebSockets (default `false`); required for a `wss` or `ws` target |

¹ A service without `rules` carries `methods`/`paths`/`git` itself and is its own only rule. Rules inherit every shared field except `name` and the grants (`methods`, `paths`, `git`).

**Strict loading.** Any problem rejects the whole file. Errors, among others:
- unquoted `yes`/`no`/`on`/`off`, unknown fields, anchors, aliases, tags, merge keys, duplicate keys;
- keys without a value (`inject:`; write `inject: []`);
- a service without any grant;
- `TRACE`/`TRACK` in `methods` (never forwarded: they echo the injected secret).

**Hosts.** `*.example.com` matches exactly one label, `**.example.com` one or more, neither `example.com` itself. Wildcards only as the whole first label and never directly above a public suffix (`*.com`, `*.github.io`).

**Paths.**
- A trailing `/` is a prefix: `/api/v1/` matches everything below, not `/api/v1`.
- `*` matches one segment; `%2A` is a literal asterisk.
- Matching is on decoded segments. `%2F` stays inside its segment and reaches the upstream unchanged; `*` matches a segment with `%2F` or `%5C` only with `allow_encoded_slash: true`.
- Paths with bytes that Go would escape again (`{`, `|`, `"`, space, non-ASCII) are refused: they could turn `%2F` into `/`.
- Git requests are recognized also behind an encoded slash (`repo.git%2Fgit-receive-pack`) and at the host root.

**Precedence.**
1. Host: of the agent's rules whose target matches, only the most specific host level counts: exact, then `*`, then `**`, then more fixed labels. A host with rules of its own is decided by them alone (`reason: host_shadowed`). Rules of other agents never shadow.
2. Path: among those rules, the most specific path or repository pattern handles the request.

Rules that could tie are a load error: same agent and target, overlapping methods, equally specific overlapping patterns (`/repos/*/issues` and `/repos/acme/*`).

**Hosts shadow, paths do not.** Below the host level, rules only add: a request passes when any rule of the level allows it, and the most specific pattern only picks the rule and its secret.
- With `org/*` (fetch and push) and `org/protected` (fetch only), a push to `org/protected` passes. To keep something out, do not grant it broadly.
- Two things belong to the handling rule alone: the refs of a push (with `org/*` → `refs/heads/*` and `org/tools` → `refs/heads/agent/*`, pushes to `org/tools` are held to the second list), and `websocket: true`.
- `check` warns about every shadowed host and about everything a broader rule still allows on the paths of a narrower one. If that is meant, grant it in the narrower rule too (`GET /notes/` and `GET, PUT /notes/agent/`).

**Inject.**

| Kind | Example | Behaviour |
|---|---|---|
| `header` | `{header: Authorization, value: "Bearer {secret}"}` | removes every client value, then sets it; not for `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Proxy-*` |
| `query` | `{query: token, value: "{secret}"}` | removes the parameter (case-insensitive, also behind `;`), then appends it |
| `ws_subprotocol` | `{ws_subprotocol: "bearer.{secret}"}` | sets `Sec-WebSocket-Protocol` (needs `websocket: true`) |
| `basic` | `{basic: {user: x-access-token, password: "{secret}"}}` | sets `Authorization: Basic …` |

Never into request bodies or WebSocket frames: where the agent writes content, that would publish the token.

**Credentials of the client.** A rule that injects a secret sends no other credential: where the client's own would win, the host would open an account the rule never meant. Removed on such rules:
- request headers `Cookie`, `X-JFrog-Art-Api`, `Ocp-Apim-Subscription-Key`, `X-Functions-Key`, `DD-Application-Key`, and every header whose name contains `auth` (`Authorization`, `X-Sentry-Auth`; not `author` or `Npm-Auth-Type`), `token`, `api-key`, `apikey`, `api_key`, `access-key`, `accesskey`, `master-key`, `secret`, `password`, `passwd` or `credential`;
- query parameters `access_token`, `private_token`, `job_token`, `token`, `auth_token`, `oauth_token`, `api_key`, `apikey`, `api-key`, `key`, `password`, `client_secret`, `sig`, `X-Amz-Signature`, `X-Amz-Security-Token`, `X-Goog-Signature` (whole names, any case: `page_token` stays), also behind `;`, where some upstreams split a query too;
- `Sec-WebSocket-Protocol` entries longer than 40 characters (`bearer.<token>`);
- `Set-Cookie` in the response: a session opened with the secret could not be masked later.

`forward_credentials` lists what passes anyway: header names, `?name` for a query parameter, `Set-Cookie`; for example `[Cookie, Set-Cookie, "?key"]`. Drops are logged as `security.credential_dropped` with the names. Rules without a secret forward everything. Bodies are not inspected (GitLab accepts `private_token` in form fields).

**git.**
- Fetch (`GET …/info/refs?service=git-upload-pack`, `POST …/git-upload-pack`) needs `fetch: true`.
- A push needs a `push_refs` entry for every ref it updates.
- Push options (`git push -o …`) need `push_options`: the exact text or a prefix ending in `*`, for example `[ci.skip, "topic=*"]`. Forges act on them: GitLab creates and merges merge requests, sets CI variables and skips its secret push protection; Gitea changes the visibility of a repository.
- A push that cannot be read is refused: any `Content-Encoding` but `identity`, a push certificate, malformed commands.
- Smart-HTTP requests are only allowed by `git` rules, never by `methods`/`paths`.
- Force pushes are not detected; use branch protection on the forge.

**Egress (off by default).** `CONNECT` tunnels without secrets, for tools that only know `HTTPS_PROXY`.
- Every `CONNECT` is refused without an `egress` block, or with `default: deny` (the default) and no `allow` list. `default: allow` warns at load.
- Patterns like `target` hosts, with an optional port (`example.com:8443`). Without one, `allow` means 443 and `deny` every port.
- `allow` and `deny` apply to every agent, `egress.agents.<name>` to one agent in addition. Prefer the latter: a shared list opens every host to every agent.
- Private addresses are refused unless `egress.private_cidrs` (or `egress.agents.<name>.private_cidrs`) lists their network, for example `[10.0.0.0/16]`. The lists above still apply, and the tunnel still has to be TLS. The proxy's own addresses stay refused.
- Hosts with a service rule are open like any other: the tunnel carries no secret, and the rule's limits do not apply inside it.
- The client's first message (within 10 s, at most 64 KiB) must be a TLS ClientHello whose server name is the `CONNECT` host; an IP target has none. Otherwise the tunnel is closed after the `200`: `not_tls`, `sni_mismatch`, or `ech` (Encrypted ClientHello with another outer name).
- Nothing inside TLS is checked: no path rules, no URL in the log, any data can leave to an allowed host, and an allowed host on a CDN can front for other sites (HTTP `Host`, or ECH with the host as outer name). Keep the list short, avoid big CDN domains, and prefer the proxy URL form where a client takes a base URL.
- A tunnel idle for `listen.tunnel_idle_seconds` (default 300) is closed.

**Secrets.**
- File: symlinks are followed (podman secrets), at most 64 KiB, one trailing line end is removed; CR, LF or NUL inside are errors.
- `secret: env:NAME` reads a variable under the same checks; `serve` removes it from its environment. Prefer files: variables show in `podman inspect`, compose files and `/proc/<pid>/environ`. A file named `env:…` is written `./env:…`.
- Shorter than 20 bytes is an error unless the service sets `allow_short_secret: true` (`check` warns). The `[REDACTED:<name>]` marker tells an agent whether a text it got echoed is a loaded secret, so a short or human-chosen value can be found by trying. Short values also mask unrelated text.

**No reload.** Configuration, secrets and CA files are read once; there is no management API. Changes, also a revoked token or a rotated secret, need a restart; run `check` first. A restart cuts streams still open after `listen.shutdown_seconds` (default 10); give the container as long to stop (`stop_grace_period`, `podman stop -t`).

## Responses
- **Redirects:** URLs in `Location`, `Content-Location` and `Link` are rewritten into proxy form when a rule of the agent reaches the target; injected query parameters are removed. The proxy never follows redirects.
- **Masking:** every response is scanned for every loaded secret, also on rules without one, as raw, base64, base64url, hex, URL-escaped and JSON-escaped text and as `user:password` of basic auth. Matches become `[REDACTED:<name>]`.
- **Scanned:** header values, header names (such headers are dropped), trailers, and bodies except known binary types (git packs, images, audio, video, fonts, archives, PDF, container layers). `application/octet-stream` and unknown, missing or repeated types are scanned.
- **Encoding:** the proxy asks for gzip and sends the body decoded; a scanned body in another encoding is refused. `Range` and `If-Range` are not forwarded.
- **Streams:** everything up to the last line break passes at once (SSE, NDJSON); the end of an unfinished line waits. How much waits depends only on line breaks and lengths, never on the content.
- **Cost:** all secrets are searched in one pass, so the cost does not grow with their number ([`bench/README.md`](bench/README.md)).
- **Timing:** an agent that gets its own text returned can learn whether some secret begins with four bytes of its choice (that reaches the first five bytes), and how far a text follows a start that three or more secrets share. Beyond that a comparison is all or nothing over 64 bytes.
- **Not passed on:** `100` and `103` responses, and `Set-Cookie` on rules with a secret unless listed in `forward_credentials`. WebSocket frames are not scanned.
- **Timeouts:** none in total. An upstream may be silent for `listen.response_idle_seconds` (default 900) before the header and within a body; then the response is cut (`upstream.timeout`, `reason: idle`). Do not set it below the longest LLM answer without streaming. A WebSocket idle for `listen.tunnel_idle_seconds` (default 300) is closed.

## Limits: what the upstream can leak
secretkeeper puts a secret only where the rule injects it: `{secret}` is expanded only in the configuration, and requests are re-framed (conflicting `Content-Length`/`Transfer-Encoding` are refused), so smuggling cannot move an injected header into a body. The upstream can still hand a secret back:
- **Stored requests.** Services that store headers or URLs where the agent can read them: request logs, error reports, inspectors. Query injection is the most exposed; prefer headers.
- **Unmasked read-back.** Masking does not cover binary types, WebSocket frames or other transformations (split, archived, encrypted, HTML entities, UTF-16).
- **New credentials.** With the injected secret the agent can create or rotate credentials (GitLab `POST /personal_access_tokens/self/rotate`, deploy keys, OAuth applications); the new value arrives unmasked. Never allow token or key management paths.
- **Other secrets the service holds.** Whatever an allowed read returns is the agent's. See "Read rules on forge APIs".

## Around the proxy
What the setup has to provide:

- **One way out.** Agent containers sit in an `internal` network, and secretkeeper is the only member with a route out. `mise run check-isolation` builds such a network with podman and tries the other ways from a test agent: routes, IPv4 and IPv6, DNS, ICMP, cloud metadata, gateway ports, the container engine socket. Run it on the host that runs the agents.
- **One network per zone.** Agents in one network reach each other without the proxy, and with `NET_RAW` or `NET_ADMIN` one can read the tokens of the others and take their addresses. Give each zone a network of its own, as in [`deploy/compose.example.yaml`](deploy/compose.example.yaml), keep `cap_drop: [ALL]`, and set `sources` for every agent.
- **No credential in the agent container** but the agent token: no API keys in the environment or `.env` files, git credential helpers, tokens in remote URLs, mounted home directories, harness logins, SSH keys or agents, cloud credentials, container engine socket.
- **Read rules on forge APIs.** `GET` on a whole API reads whatever the token can read: file contents of every repository whatever `git.repos` says (Gitea `/raw/` and `/archive/`, GitHub `/contents/`, GitLab `/repository/files/`), CI/CD variables (GitLab `/projects/:id/variables`), job logs, artifacts, webhook settings, secret-scanning alerts. These reach the agent unmasked. Issue tokens with the least rights and list the paths, as [`config.example.yaml`](config.example.yaml) does.
- **CI on agent branches.** An agent that may push `refs/heads/agent/*` writes the workflow files there. A forge that runs them with secrets hands those secrets to the agent. Limit secrets and runners to protected branches, or require an approval. The same goes for deploy hooks, preview environments and push options.
- **Data leaves where the agent may write.** Everything the agent can read can leave through any allowed write: an issue, a comment, a push, an LLM prompt. Those are logged. Through a `CONNECT` tunnel it leaves unseen: registries accept publishes, and the Go module proxy fetches any module path. Leave `egress` off where possible, or use the proxy URL form with `methods: [GET]` or a read-only mirror. A helper service with a way out of its own (search, MCP server, fetch tool) is a second exit.

## Clients
The base URL is the proxy URL of the API, and the agent token takes the place of the API key. This serves API keys and long-lived tokens, not logins the client renews itself (subscription and cloud sign-ins, AWS request signing, Google application default credentials, Microsoft Entra ID).

Tested: Claude Code 2.1.347 against a stub, one non-interactive request. The entries for Codex CLI, OpenCode and Hermes Agent follow their documentation and were not run.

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

- **Claude Code:** the domain check of its WebFetch tool goes to `api.anthropic.com` directly; `skipWebFetchPreflight` turns it off.
- **Codex CLI:** its built-in OpenAI provider (`openai_base_url`) tries a WebSocket on `/v1/responses` first: allow `GET` there with `websocket: true`, or it gets `403`. A provider entry as above keeps to HTTP.
- **Gemini, Azure OpenAI:** the token goes where the key goes (`x-goog-api-key`, `api-key`); the rule injects the real key into the same header.
- **Hermes Agent:** its messaging gateway and tool backends have hosts of their own. A Telegram bot token is part of the URL path, where nothing can be injected.
- **Any client:** a rule with a secret drops other credentials, see "Credentials of the client".

## Package managers
Package managers go through `CONNECT` with an egress allow list. The proxy URL form does not fit them:
- **Lockfiles** (`package-lock.json`, `uv.lock`, pip-tools) would record `http://secretkeeper:8080/…` URLs that fail everywhere else.
- **Second hosts:** metadata and files come from different hosts (PyPI: `pypi.org`, `files.pythonhosted.org`) or from a CDN; secretkeeper does not rewrite links inside bodies.

**Setup.** Uncomment the `egress` block of [`config.example.yaml`](config.example.yaml) and delete the ecosystems you do not use. Set `HTTPS_PROXY` and `NO_PROXY` in the agent container as above. A host that is still missing is logged as `security.egress_denied` with `reason: not_allowed`.

| Ecosystem | Tools | Proxy setting | Notes |
|---|---|---|---|
| JavaScript | npm, pnpm, yarn | `HTTPS_PROXY` | |
| Python | pip, uv, poetry | `HTTPS_PROXY` | |
| Go | go | `HTTPS_PROXY` | set `GOPROXY=https://proxy.golang.org` without `,direct`: direct downloads go to the forges, which are not in the list |
| Rust | cargo, rustup | `HTTPS_PROXY` | git dependencies need their forge |
| Java, Kotlin | Maven, Gradle | **not** `HTTPS_PROXY` | Maven: `<proxy>` in `~/.m2/settings.xml` with `username`/`password` (token as password). Gradle: `systemProp.https.proxyHost`, `…proxyPort`, `…proxyUser`, `…proxyPassword` in `gradle.properties`. Java refuses Basic auth for tunnels unless `-Djdk.http.auth.tunneling.disabledSchemes=` is set (`MAVEN_OPTS`, `org.gradle.jvmargs` or `JAVA_TOOL_OPTIONS`). The Gradle wrapper may redirect its download |
| Ruby | gem, bundler | `HTTPS_PROXY` | |
| PHP | composer | `HTTPS_PROXY` | archives mostly come from GitHub (`codeload.github.com`, `api.github.com`), see below |
| .NET | dotnet, NuGet | `HTTPS_PROXY` | |

- **GitHub downloads** (Go direct mode, Composer archives, cargo git dependencies, installers like mise) need `github.com` and its download hosts on the egress list, also next to GitHub services.
- **Tools** (Node, Python, Go, Java, …): install them into the agent image (`mise install` in the Containerfile), not at run time.
- **Private registries:** a service with the token injected and the tool pointed at the proxy URL form, which then ends up in the lockfile.

## Logging
One JSON line per event on stdout (`LOG_FORMAT=text` for development).
- Every line: `time`, `level`, `class`, `event`, `msg`.
- Request lines add `request_id` (returned to the agent as `X-Secretkeeper-Request-Id`), `source`, `agent`, `rule`, `method`, `scheme`, `host`, `port`, `path`, `query_keys`, `status`, `bytes_in`, `bytes_out`, `duration_ms`, `upstream_ms`.
- Never logged, at any level: header values, bodies, query values.

| Class | Content | Default |
|---|---|---|
| `access` | one line per finished request | info |
| `security` | denials and suspicious events | warn |
| `upstream` | connection problems upstream | warn |
| `config` | load, warnings | info |
| `lifecycle` | start, stop | info |

- `LOG_LEVEL` (or `log.level`) sets the global level, `LOG_LEVEL_<CLASS>` one class. `access` and `security` are the audit trail and cannot be set above their default.
- Repeated denials are summarized after 10 per minute as `security.deny_suppressed` (`agent` or `source`, `host`, `port`, `path_area`, `suppressed`). They count together per agent (the source address while none is known), target, reason and the first two path segments.
- `security.credential_dropped` is summarized per agent and rule. Beyond 1000 keys in a minute the count is per agent and reason (`many_keys`).

Debug level adds rules, reasons, counts and times, never values:
- `LOG_LEVEL_SECURITY=debug`: after `security.no_rule`, `security.rule_trace` (same `request_id`) lists every rule of the agent with the first check it fails: `"rules":["gitea/api-read: method","gitea/git: git_only","github: host"]`. Reasons: `host`, `port`, `scheme`, `method`, `path`, `git_only`, `not_git`, `git_operation`, `git_repository`, and for rules that would allow the request `host_shadowed`, `less_specific`, `rule_conflict`. Rules for the request's host come first; at most 40 are named (`checked`, `omitted`). `security.cookie_dropped` counts the `Set-Cookie` headers a rule with a secret kept back.
- `LOG_LEVEL_UPSTREAM=debug`: `upstream.connection` for every forwarded request: `reused` and `idle_ms`, or `dns_ms`, `connect_ms` and `tls_ms`, and the `protocol`.

| Event | Class | Meaning |
|---|---|---|
| `access.forwarded` | access | request forwarded, status from upstream |
| `access.denied` | access | request denied; details in the `security` line with the same `request_id` |
| `access.tunneled` | access | `CONNECT` tunnel closed |
| `access.tunnel_opened` / `access.websocket_opened` | access | a tunnel or WebSocket is open; its closing line has the same `request_id`. Without this line, no tunnel and no WebSocket |
| `security.auth_missing` / `auth_invalid` / `source_mismatch` | security | no token, unknown token, token from a wrong source address |
| `security.limit_exceeded` | security | `reason: concurrency_limit` or `rate_limit` (with `retry_after`); `limit` is logged |
| `security.connection_limit` | security | connection reset, the source address holds its share (`listener`: `proxy` or `health`, `source`, `limit`) |
| `security.no_rule` | security | no rule allows the request (`reason: no_rule`, `rule_conflict`, `host_shadowed`, or `method_not_allowed` for `TRACE`/`TRACK`) |
| `security.bad_target` | security | target not in proxy form or not normalized (`reason`: `userinfo`, `encoded_host`, `dot_segment`, `bad_port`, `bad_escape`, …) |
| `security.ssrf_blocked` | security | target resolves to a private address without allowance |
| `security.plain_with_secret` | security | secret over `http`/`ws` |
| `security.upgrade_denied` | security | `Upgrade` other than `websocket` (`reason: upgrade_denied`), or a rule without `websocket: true` (`websocket_not_allowed`) |
| `security.git_ref_denied` | security | push refused: `ref_not_allowed` (with `ref`), `push_option_not_allowed` (with `option`), `push_encoded`, `push_unreadable` |
| `security.credential_dropped` | security | client credentials not forwarded by a rule with a secret (`names`, `count`) |
| `security.egress_denied` | security | `CONNECT` denied (`bad_port`, `bad_host`, `not_allowed`, `private_target`) or tunnel closed after the ClientHello (`not_tls`, `sni_mismatch`, `ech`, with `server_name`) |
| `security.metrics_denied` | security | `/metrics` refused (`no_metrics_token`, `missing_token`, `bad_token`, with `source`) |
| `security.secret_redacted` | security | a secret was masked in a response (`secret` name, `location`) |
| `security.log_redacted` | security | the final pass removed a secret from a log line: a bug, please report |
| `security.deny_suppressed` | security | repeated denials summarized |
| `security.rule_trace` / `security.cookie_dropped` | security | debug level only |
| `security.log_recovered` | security | the log is writable again after a write error |
| `upstream.tls_failed` / `timeout` / `failed` / `bad_response` / `canceled` | upstream | upstream problems as a `reason` code (`timeout` with `reason: idle`: silent for too long) |
| `upstream.connection` | upstream | debug level only |
| `config.loaded` / `config.warning` | config | configuration active, non-fatal findings |
| `lifecycle.started` / `stopping` / `stopped` | lifecycle | on a stop signal no new connections are accepted; open requests get `listen.shutdown_seconds`, then they are closed and still write their access line |

- **No secrets in logs:** secrets live in a type that always prints `[REDACTED:<name>]`; only the injecting code may reveal the value (enforced by a test). A final pass masks secret values and token-shaped text in every line. The test suite runs with canary secrets and fails if one appears in a log line or a response.
- **Fail-closed:** if a `security` line cannot be written, the request gets `503`; while the log is not writable, nothing is forwarded.

**Keep the audit trail.** The lines on stdout are the only record, and whatever collects them can lose them:
- **journald drops** what a service logs beyond 10,000 messages in 30 s (`RateLimitBurst`, `RateLimitIntervalSec`; `LogRateLimitBurst` for one unit) and only notes `Suppressed <n> messages from <unit>`. In 30 s an agent can cause about three times its `max_requests_per_minute` in lines, 900 with the default, so eleven agents stay below the limit. Keep the sum over all agents below it: lower the rates or raise the limit. With Docker, the containers of one daemon share a limit.
- **Full logs delete the oldest lines** (`SystemMaxUse`, size-capped files). An access line has about 350 bytes: 100 MB hold some 280,000 requests, which one agent at the default rate sends in 16 hours.

Send the lines to a log server the agents cannot reach, and alert there. Look first at `security.secret_redacted`, `security.source_mismatch`, `security.ssrf_blocked`, `security.egress_denied` with `sni_mismatch`, `ech` or `not_tls`, `security.git_ref_denied`, `security.limit_exceeded`, `security.connection_limit` and `security.log_redacted`; also at journald's note about suppressed messages and at a failing `/readyz`.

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
The health listener (`listen.health`, default `:9090`) takes 64 connections, 16 from one source address, and closes idle ones after 30 s.
- `/healthz`, `/readyz`: open for probes. Not ready while the audit log cannot be written.
- `/metrics` (Prometheus text format): requests by agent, rule and status, denials by reason, redactions, dropped client credentials, open connections, streams and tunnels, refused connections, request and upstream durations (histograms without labels), upstream connections open and opened.
- `/metrics` names agents, rules and secrets, never values. Loopback gets it without a token; others need `Authorization: Bearer <token>` for `listen.metrics_token_sha256` (create it with `secretkeeper token`; not an agent token). Refusals are `401` and `security.metrics_denied`. Prometheus: `authorization: {credentials_file: /run/secrets/secretkeeper-metrics}`.

## Container
```sh
$> mise run image                # deploy/build-image.sh: localhost/secretkeeper:dev from HEAD
$> mise run check-reproducible   # binary and image are bit-identical when rebuilt
$> mise run check-artifacts      # no .git, names, e-mail addresses or home paths in the image
$> mise run check-isolation      # real podman networks: the agent only gets out through secretkeeper
```
- Built from `git archive` with all timestamps set to 0 and without the buildah version label: the same revision gives the same image ID.
- The base image is pinned by digest. The runtime image is `scratch` with the static binary and the CA certificates, runs as UID 65532 and has a health check (`secretkeeper health`).
- [`deploy/compose.example.yaml`](deploy/compose.example.yaml): read-only root file system, all capabilities dropped, `no-new-privileges`, an init process, memory, PID and CPU limits, logs to journald under a fixed tag, one `internal: true` network per zone.
- CI builds the image on every push. Pushes to `main` publish it as `docker.io/shadowhunt/secretkeeper` (`latest` and the short SHA), with all times 0 and no buildah label: rebuilding a commit gives the same digest.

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

- **Rotate the secrets** of an instance built before 2026-12-25 (commit `8127206`) if an agent you do not trust could reach it: chunk sizes of a streamed response could tell an agent the bytes of a loaded secret.
- A rule with a secret forwards no other client credential and no `Set-Cookie`; `forward_credentials` lists exceptions.
- `git push -o …` needs `push_options` on the rule.
- A secret shorter than 20 bytes needs `allow_short_secret: true` on its service.
- One source address may hold a quarter of `listen.max_connections` (`listen.max_connections_per_source`), and an agent may send 300 requests per minute unless it sets `max_requests_per_minute`.
- A response whose upstream is silent for 15 minutes is cut; an idle WebSocket is closed after 5 minutes (`listen.response_idle_seconds`, `listen.tunnel_idle_seconds`).
- A WebSocket only opens on a rule with `websocket: true`; a `wss` or `ws` target without it is a load error.
- An `egress` `deny` entry without a port closes every port of the host, not only 443.
- `CONNECT` to a host with a service rule is no longer refused; it follows the egress lists like any other host.
- `check` warns about agents without `sources` and about everything a broader rule still allows on the paths of a narrower one. Run it before the restart.

## License
[AGPL-3.0-or-later](LICENSE)
