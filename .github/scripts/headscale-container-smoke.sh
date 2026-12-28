#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE_REFERENCE:?Build output must identify an immutable image digest}"
: "${GITHUB_SHA:?The source commit is required}"
: "${RUNNER_TEMP:?A temporary runner directory is required}"

work=$(mktemp -d "$RUNNER_TEMP/headscale-container-smoke.XXXXXX")
container="headscale-quota-smoke-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    docker logs "$container" || true
  fi
  docker rm --force "$container" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker pull --platform=linux/amd64 "$IMAGE_REFERENCE"
docker run --rm --env HEADSCALE_CHECK_UPDATES=false "$IMAGE_REFERENCE" version -o json > "$work/version.json"
jq --exit-status --arg revision "$GITHUB_SHA" '.Commit == $revision' "$work/version.json"

mkdir "$work/data"
cat > "$work/config.yaml" <<'YAML'
server_url: https://headscale.example.com
listen_addr: 0.0.0.0:8080
check_updates: false
auto_update:
  check_client_versions: false
derp:
  server:
    enabled: true
    verify_clients: true
    add_region_to_map: true
    region_id: 999
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: /var/lib/headscale/derp.key
  urls: []
  paths: []
  quota:
    enabled: true
    node_ids: ["42"]
YAML

# The image must contain this fork's configuration and have no compiled quota.
if docker run --rm \
  --volume "$work/config.yaml:/etc/headscale/config.yaml:ro" \
  "$IMAGE_REFERENCE" check all /etc/headscale/config.yaml > "$work/missing-allowance.log" 2>&1; then
  printf 'A quota-enabled container accepted a missing allowance\n' >&2
  exit 1
fi
grep --quiet 'derp.quota.limit_bytes' "$work/missing-allowance.log"

if docker run --rm \
  --volume "$work/config.yaml:/etc/headscale/config.yaml:ro" \
  --env HEADSCALE_DERP_QUOTA_LIMIT_BYTES=0 \
  "$IMAGE_REFERENCE" check all /etc/headscale/config.yaml > "$work/zero-allowance.log" 2>&1; then
  printf 'A quota-enabled container accepted a zero allowance\n' >&2
  exit 1
fi
grep --quiet 'derp.quota.limit_bytes' "$work/zero-allowance.log"

# This allowance is injected only for the smoke test, never baked into an image.
docker run --detach --name "$container" \
  --publish 127.0.0.1::8080 \
  --volume "$work/config.yaml:/etc/headscale/config.yaml:ro" \
  --volume "$work/data:/var/lib/headscale" \
  --env HEADSCALE_DERP_QUOTA_LIMIT_BYTES=1048576 \
  "$IMAGE_REFERENCE" serve
port=$(docker inspect --format '{{(index (index .NetworkSettings.Ports "8080/tcp") 0).HostPort}}' "$container")
ready=false
for _ in $(seq 1 60); do
  if curl --fail --silent --show-error --max-time 2 "http://127.0.0.1:$port/ready" > "$work/ready.json" 2>/dev/null; then
    ready=true
    break
  fi
  sleep 1
done
if [ "$ready" != true ]; then
  printf 'The quota-enabled container never became ready\n' >&2
  exit 1
fi
curl --fail --silent --show-error --max-time 5 "http://127.0.0.1:$port/health"
test -f "$work/data/relay-quota.sqlite"
