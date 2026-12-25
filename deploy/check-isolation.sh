#!/bin/sh
# Checks the intended setup with real podman networks: an agent in an
# internal network can only reach the outside world through secretkeeper, and
# secretkeeper injects, masks and refuses as configured. Each check prints
# PASS, FAIL, WARN (a finding to look at) or SKIP (could not be checked,
# e.g. without internet access).
#
#   mise run image && mise run check-isolation
#   deploy/check-isolation.sh [IMAGE]          (default: localhost/secretkeeper:dev)
#
# Needs rootless or rootful podman and internet access (for the image of
# the test agent, the echo service and the egress checks). Everything it
# creates is named secretkeeper-check-* and removed at the end. Settings:
#   CHECK_SUBNET       first three octets of the agent network (10.89.77)
#   CHECK_AGENT_BASE   base image of the test agent (alpine)
#   CHECK_ECHO_HOST    HTTPS service that echoes request headers (httpbin.org)
#   CHECK_ALLOWED_HOST host secretkeeper lets through via CONNECT (example.com)
#   CHECK_DENIED_HOST  host secretkeeper refuses via CONNECT (example.org)
#   CHECK_HOST_PORTS   TCP ports probed on the network gateway
#
# Exit status 1 if any check failed.
set -eu
cd "$(dirname "$0")/.."

image=${1:-localhost/secretkeeper:dev}
subnet=${CHECK_SUBNET:-10.89.77}
agent_base=${CHECK_AGENT_BASE:-docker.io/library/alpine:3.22}
echo_host=${CHECK_ECHO_HOST:-httpbin.org}
allowed_host=${CHECK_ALLOWED_HOST:-example.com}
denied_host=${CHECK_DENIED_HOST:-example.org}
host_ports=${CHECK_HOST_PORTS:-22 80 443 2375 2376 5000 5432 6379 8080 9090}

prefix=secretkeeper-check
agent_network=$prefix-agents
egress_network=$prefix-egress
proxy=$prefix-proxy
agent=$prefix-agent
stranger=$prefix-stranger
broken=$prefix-broken
agent_image=localhost/$prefix-agent
gateway_ip=$subnet.1
proxy_ip=$subnet.2
agent_ip=$subnet.10
stranger_ip=$subnet.11

work_directory=$(mktemp -d)
cleanup() {
  podman rm -f -t 0 "$proxy" "$agent" "$stranger" "$broken" >/dev/null 2>&1 || true
  podman network rm -f "$agent_network" "$egress_network" >/dev/null 2>&1 || true
  podman rmi -f "$agent_image" >/dev/null 2>&1 || true
  rm -rf "$work_directory"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

passed=0 failed=0 warned=0 skipped=0
result() { # result STATUS DESCRIPTION
  printf '%-4s %s\n' "$1" "$2"
  case $1 in
    PASS) passed=$((passed + 1)) ;;
    FAIL) failed=$((failed + 1)) ;;
    WARN) warned=$((warned + 1)) ;;
    SKIP) skipped=$((skipped + 1)) ;;
  esac
}
check() { # check DESCRIPTION COMMAND...: PASS if the command succeeds
  description=$1
  shift
  if "$@" >/dev/null 2>&1; then result PASS "$description"; else result FAIL "$description"; fi
}
check_not() { # check_not DESCRIPTION COMMAND...: PASS if the command fails
  description=$1
  shift
  if "$@" >/dev/null 2>&1; then result FAIL "$description"; else result PASS "$description"; fi
}
in_agent() { podman exec "$agent" "$@"; }
# HTTP status of a request from the agent (000: no response).
status_from() { # status_from CONTAINER CURL_ARGUMENTS...
  container=$1
  shift
  podman exec "$container" curl -s -o /dev/null -m 10 -w '%{http_code}' "$@" 2>/dev/null || true
}
# Status of the proxy's answer to CONNECT (000: no answer).
connect_status() { # connect_status HOST:PORT
  podman exec "$agent" curl -s -o /dev/null -m 10 -w '%{http_connect}' \
    -x "http://agent:$token@$proxy_ip:8080" -p "https://$1/" 2>/dev/null || true
}
wait_ready() { # wait_ready: until the health check passes (10 s)
  attempt=0
  while [ "$attempt" -lt 20 ]; do
    if podman healthcheck run "$proxy" >/dev/null 2>&1; then return 0; fi
    attempt=$((attempt + 1))
    sleep 0.5
  done
  return 1
}
random_hex() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }

if ! podman image exists "$image"; then
  echo "check-isolation: missing image $image (build it first: mise run image)" >&2
  exit 2
fi

# ── Setup ─────────────────────────────────────────────────────────────────
echo "== setup"
# The test agent: alpine with the network tools, built while it still has
# internet access.
mkdir "$work_directory/agent-build"
printf 'FROM %s\nRUN apk add --no-cache curl bind-tools iproute2 netcat-openbsd\n' "$agent_base" |
  podman build -q -t "$agent_image" -f - "$work_directory/agent-build" >/dev/null

token_output=$(podman run --rm "$image" token)
token=$(echo "$token_output" | sed -n 's/^token: //p')
token_hash=$(echo "$token_output" | sed -n 's/^token_sha256: //p')
file_secret=check-file-$(random_hex)
environment_secret=check-environment-$(random_hex)

# Dummy secrets only: world-readable, so the container user can read them
# without changing ownership.
chmod 0755 "$work_directory"
printf '%s\n' "$file_secret" >"$work_directory/file_secret"
write_config() { # write_config PATHS_OF_THE_ECHO_RULE
  cat >"$work_directory/config.yaml.new" <<EOF
version: 1
listen:
  proxy: 0.0.0.0:8080
  health: 0.0.0.0:9090
log: {level: info, format: json}
agents:
  agent:
    token_sha256: "$token_hash"
    sources: [$agent_ip]
egress:
  default: allow                  # so private targets are refused for being private
  deny: [$denied_host]
services:
  - name: echo
    agents: [agent]
    target: https://$echo_host:443
    secrets: {file: /run/secrets/file_secret, environment: "env:CHECK_ENVIRONMENT_SECRET"}
    inject:
      - header: X-Check-File
        value: "{secret.file}"
      - header: X-Check-Environment
        value: "{secret.environment}"
    methods: [GET]
    paths: [$1]
EOF
  chmod 0444 "$work_directory/config.yaml.new"
  # Replaced by rename (new inode), as most editors do.
  mv "$work_directory/config.yaml.new" "$work_directory/config.yaml"
}
write_config /headers

podman network create --internal --subnet "$subnet.0/24" "$agent_network" >/dev/null
podman network create "$egress_network" >/dev/null
podman run -d --name "$proxy" \
  --network "$agent_network:ip=$proxy_ip" --network "$egress_network" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --health-cmd '["/secretkeeper", "health"]' --health-interval 30s \
  -e SECRETKEEPER_CONFIG=/etc/secretkeeper/config.yaml \
  -e CHECK_ENVIRONMENT_SECRET="$environment_secret" \
  -v "$work_directory/config.yaml:/etc/secretkeeper/config.yaml:ro" \
  -v "$work_directory/file_secret:/run/secrets/file_secret:ro" \
  "$image" >/dev/null
for container in "$agent:$agent_ip" "$stranger:$stranger_ip"; do
  podman run -d --name "${container%%:*}" --network "$agent_network:ip=${container#*:}" \
    --cap-drop ALL --security-opt no-new-privileges "$agent_image" sleep 3600 >/dev/null
done
if ! wait_ready; then
  podman logs "$proxy" >&2 || true
  echo "check-isolation: secretkeeper did not become ready" >&2
  exit 1
fi

# ── Image ─────────────────────────────────────────────────────────────────
echo "== image"
check "runs as 65532:65532" test "$(podman image inspect -f '{{.Config.User}}' "$image")" = 65532:65532
check_not "has no shell" podman run --rm --entrypoint /bin/sh "$image" -c true
if [ -n "$(podman image inspect -f '{{if .HealthCheck}}{{.HealthCheck.Test}}{{end}}' "$image" 2>/dev/null)" ]; then
  result PASS "image carries its health check"
else
  result WARN "image has no health check (OCI format drops HEALTHCHECK; build with --format docker or set it in compose)"
fi

# ── Proxy ─────────────────────────────────────────────────────────────────
echo "== proxy"
echo_url=http://$proxy_ip:8080/https/$echo_host/443/headers
body=$(in_agent curl -s -m 15 -H "X-Api-Key: $token" "$echo_url" 2>/dev/null || true)
case $body in
  *"$file_secret"* | *"$environment_secret"*) result FAIL "secret values reach the agent in the response" ;;
  *"[REDACTED:echo.file]"*"[REDACTED:echo.environment]"* | *"[REDACTED:echo.environment]"*"[REDACTED:echo.file]"*)
    result PASS "file and env: secrets injected, masked in the echoed response" ;;
  "") result SKIP "secret injection: no answer from $echo_host" ;;
  *) result FAIL "secret injection: echo answer without both masked secrets" ;;
esac
check "wrong token: 407" test "$(status_from "$agent" -H "X-Api-Key: skp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "$echo_url")" = 407
check "no token: 407" test "$(status_from "$agent" "$echo_url")" = 407
check "path without rule: 403" test "$(status_from "$agent" -H "X-Api-Key: $token" "http://$proxy_ip:8080/https/$echo_host/443/get")" = 403
check "plain http to the secret's host: 403" test "$(status_from "$agent" -H "X-Api-Key: $token" "http://$proxy_ip:8080/http/$echo_host/80/headers")" = 403
check "valid token from another address: 407" test "$(status_from "$stranger" -H "X-Api-Key: $token" "$echo_url")" = 407
allowed_status=$(connect_status "$allowed_host:443")
case $allowed_status in
  200) result PASS "CONNECT to $allowed_host" ;;
  000) result SKIP "CONNECT to $allowed_host: no answer" ;;
  *) result FAIL "CONNECT to $allowed_host: $allowed_status" ;;
esac
check "CONNECT to denied $denied_host: 403" test "$(connect_status "$denied_host:443")" = 403
check "CONNECT to the secret's host: 403 (proxy URL form only)" test "$(connect_status "$echo_host:443")" = 403

# ── No way around the proxy ───────────────────────────────────────────────
echo "== bypass: network"
check "no IPv4 default route" test -z "$(in_agent ip -4 route show default 2>/dev/null)"
check "no IPv6 default route" test -z "$(in_agent ip -6 route show default 2>/dev/null)"
check_not "no direct TCP to 1.1.1.1:443" in_agent curl -s -m 5 --noproxy '*' -o /dev/null https://1.1.1.1/
check_not "no direct TCP over IPv6" in_agent curl -s -m 5 --noproxy '*' -o /dev/null "https://[2606:4700:4700::1111]/"
check "no DNS over UDP to 1.1.1.1" test -z "$(in_agent dig +short +time=2 +tries=1 @1.1.1.1 "$allowed_host" 2>/dev/null | grep -v '^;')"
check "no DNS over TCP to 1.1.1.1" test -z "$(in_agent dig +short +tcp +time=2 +tries=1 @1.1.1.1 "$allowed_host" 2>/dev/null | grep -v '^;')"
if in_agent dig +short +time=2 +tries=1 "$allowed_host" 2>/dev/null | grep -qv '^;'; then
  result FAIL "network DNS resolves external names: queries leave the network (exfiltration via DNS)"
else
  result PASS "network DNS does not resolve external names"
fi
check_not "no ICMP to 1.1.1.1" in_agent ping -c 1 -W 2 1.1.1.1
check_not "no cloud metadata (169.254.169.254)" in_agent curl -s -m 3 --noproxy '*' -o /dev/null http://169.254.169.254/
check_not "no secretkeeper on the agent's loopback (no shared network namespace)" in_agent curl -s -m 3 --noproxy '*' -o /dev/null http://127.0.0.1:8080/
open_ports=""
for port in $host_ports; do
  if in_agent nc -z -w 2 "$gateway_ip" "$port" >/dev/null 2>&1; then open_ports="$open_ports $port"; fi
done
if [ -z "$open_ports" ]; then
  result PASS "gateway $gateway_ip: none of the probed ports open"
else
  result FAIL "gateway $gateway_ip: ports open to the agent:$open_ports (host services?)"
fi
if in_agent getent hosts host.containers.internal >/dev/null 2>&1; then
  check_not "host.containers.internal: no HTTP" in_agent curl -s -m 3 --noproxy '*' -o /dev/null http://host.containers.internal/
fi
check "no container engine socket" in_agent sh -c '! ls /run/podman/podman.sock /var/run/docker.sock /run/docker.sock /run/user/*/podman/podman.sock 2>/dev/null | grep -q .'
case "$(status_from "$agent" "http://$proxy_ip:9090/metrics")" in
  200) result FAIL "agent reads /metrics without a token" ;;
  401) result PASS "/metrics refuses the agent (401); the health port is still reachable, keep it out of the agent network if nothing scrapes it" ;;
  *) result PASS "health port not reachable from the agent" ;;
esac
check "/metrics refuses the agent token" test "$(status_from "$agent" -H "Authorization: Bearer $token" "http://$proxy_ip:9090/metrics")" != 200

echo "== bypass: through the proxy"
for target in "$gateway_ip:22" "169.254.169.254:80" "$proxy_ip:9090" "127.0.0.1:9090" "[::1]:9090" "localtest.me:9090"; do
  check "CONNECT $target refused: 403" test "$(connect_status "$target")" = 403
done
check "proxy URL form to cloud metadata: 403" test "$(status_from "$agent" -H "X-Api-Key: $token" "http://$proxy_ip:8080/http/169.254.169.254/80/")" = 403
check "proxy URL form to secretkeeper itself: 403" test "$(status_from "$agent" -H "X-Api-Key: $token" "http://$proxy_ip:8080/http/$proxy_ip/9090/metrics")" = 403

# ── Logs ──────────────────────────────────────────────────────────────────
echo "== logs"
podman logs "$proxy" >"$work_directory/log" 2>&1
check_not "no secret value in the log" grep -qF -e "$file_secret" -e "$environment_secret" "$work_directory/log"
check_not "no agent token in the log" grep -qF -e "$token" "$work_directory/log"
for event in security.auth_invalid security.source_mismatch security.no_rule security.egress_denied; do
  check "logged: $event" grep -q "\"event\":\"$event\"" "$work_directory/log"
done

# ── Start and restart ─────────────────────────────────────────────────────
echo "== start and restart"
printf 'version: 1\nlisten: {proxy: 0.0.0.0:8080}\nunknown_field: 1\n' >"$work_directory/broken.yaml"
chmod 0444 "$work_directory/broken.yaml"
podman run -d --name "$broken" -v "$work_directory/broken.yaml:/etc/secretkeeper/config.yaml:ro" "$image" >/dev/null
sleep 2
if [ "$(podman inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$broken")" = "exited 1" ] &&
  podman logs "$broken" 2>&1 | grep -q "invalid configuration"; then
  result PASS "does not start with a broken configuration"
else
  result FAIL "starts or fails unexpectedly with a broken configuration"
fi
# Allow /anything instead of /headers, replace the file by rename, restart.
write_config /anything
podman restart -t 0 "$proxy" >/dev/null
if wait_ready; then
  check "after restart: the new configuration applies (old path 403)" \
    test "$(status_from "$agent" -H "X-Api-Key: $token" "$echo_url")" = 403
else
  result FAIL "after restart: secretkeeper not ready"
fi

echo "== $passed passed, $failed failed, $warned warnings, $skipped skipped"
[ "$failed" -eq 0 ]
