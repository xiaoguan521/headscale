#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE_REFERENCE:?An image digest that passed smoke tests is required}"
: "${KO_DOCKER_REPO:?The destination image repository is required}"
: "${RUNNER_TEMP:?A temporary runner directory is required}"
: "${GITHUB_STEP_SUMMARY:?The workflow summary path is required}"

artifacts="$RUNNER_TEMP/headscale-container-artifacts"
mkdir -p "$artifacts"
crane manifest "$IMAGE_REFERENCE" > "$artifacts/manifest.json"
jq --exit-status '.manifests | any(.platform.os == "linux" and .platform.architecture == "amd64")' "$artifacts/manifest.json"
jq --exit-status '.manifests | any(.platform.os == "linux" and .platform.architecture == "arm64")' "$artifacts/manifest.json"

# Update the convenience tag only after the actual image passed smoke tests.
crane tag "$IMAGE_REFERENCE" relay-quota
test "$(crane digest "$KO_DOCKER_REPO:relay-quota")" = "${IMAGE_REFERENCE##*@}"

for arch in amd64 arm64; do
  archive="$artifacts/headscale-derp-linux-$arch.tar"
  crane pull --platform="linux/$arch" --format=legacy "$KO_DOCKER_REPO:relay-quota" "$archive"
  gzip -1 "$archive"
done
(
  cd "$artifacts"
  sha256sum ./*.tar.gz > SHA256SUMS
)
printf '%s\n' "$IMAGE_REFERENCE" > "$artifacts/IMAGE_REFERENCE"
printf '%s\n' "$GITHUB_SHA" > "$artifacts/SOURCE_COMMIT"
{
  printf '## Headscale with embedded DERP and configurable quotas\n\n'
  printf 'Image: `%s:relay-quota`\n\n' "$KO_DOCKER_REPO"
  printf 'Immutable image: `%s`\n\n' "$IMAGE_REFERENCE"
  printf 'Source commit: `%s`\n\n' "$GITHUB_SHA"
  printf 'Platforms: `linux/amd64`, `linux/arm64`.\n\n'
  printf 'Download `headscale-derp-linux-images` for Docker-loadable archives and checksums.\n\n'
  printf 'Set `HEADSCALE_DERP_QUOTA_LIMIT_BYTES` or `derp.quota.limit_bytes` at deployment time. The image has no built-in allowance.\n'
} >> "$GITHUB_STEP_SUMMARY"
