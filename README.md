# secretkeeper
Egress proxy for coding agents that injects credentials into outgoing requests, so the agent never sees them.

> **Status:** project skeleton. The proxy is not implemented yet.

## Idea
A coding agent (Claude Code, OpenCode, …) can be turned against its user through prompt injection. Anything the agent process can read, the model can read and leak. secretkeeper keeps API keys and tokens out of the agent's reach:

- The agent only holds a per-agent proxy token (`skp_…`), worthless without network access to the proxy.
- Clients point their base URL at secretkeeper (`http://secretkeeper:8080/https/api.example.com/443/…`); secretkeeper opens its own verified TLS connection upstream and injects the real credential.
- Every secret is bound to the targets its rule allows: host, port, method and path. Default deny.
- git over HTTPS is understood: repository allowlist, fetch on/off, allowed push refs.
- Private upstream addresses are blocked unless a rule allows exactly that address.
- Traffic without secrets can pass through via `CONNECT` with its own allow/deny list.
- Structured logs with classes and stable event codes; secret values are never logged.

No TLS interception, no custom CA. See [`config.example.yaml`](config.example.yaml) for the planned configuration format.

## Setup tools
[mise](https://mise.jdx.dev) installs Go and the linters as pinned in `mise.toml`, and writes the git hooks:
```sh
$> mise install
```

## Check source code
```sh
$> mise run lint
$> mise run test
```

## Build
```sh
$> mise run build
$> ./secretkeeper -version
```

## License
[AGPL-3.0-or-later](LICENSE)
