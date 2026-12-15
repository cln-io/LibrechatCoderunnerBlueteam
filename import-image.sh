#!/usr/bin/env bash
# Load a built image tarball, verify it, tag it for your registry and push it.
#
#   REGISTRY=registry.example.org ./import-image.sh FILE.tar.gz SHA256
#   REGISTRY=registry.example.org ./import-image.sh 'https://<send-host>/download/...#key' SHA256
#
# The URL form downloads with ffsend first (FFSEND=/path/to/ffsend, default: ffsend on PATH or ./ffsend).
# Each download uses up one of the Send link's allowed downloads.
# Needs: docker, logged in to REGISTRY.
# Optional: PREPULL_HOST=<ssh target> pulls the pushed image on the host that runs the sandbox. Useful when
# that host starts the runner with a plain `docker run` that has no registry credentials.
set -euo pipefail
src=${1:?usage: import-image.sh FILE|URL SHA256}
want=${2:?usage: import-image.sh FILE|URL SHA256}
REGISTRY=${REGISTRY:?set REGISTRY to the registry to push to, e.g. registry.example.org}

if [[ "$src" == http* ]]; then
  ff=${FFSEND:-$(command -v ffsend || echo ./ffsend)}
  [ -x "$ff" ] || { echo "ffsend not found (set FFSEND=/path/to/ffsend), or download the file yourself and pass it" >&2; exit 1; }
  dir=$(mktemp -d ./send-dl.XXXX)
  "$ff" download --no-interact --force --output "$dir/" "$src"
  file=$(ls "$dir"/*.tar.gz | head -1)
else
  file=$src
fi

echo "== verifying sha256"
got=$(sha256sum "$file" | cut -d' ' -f1)
[ "$got" = "$want" ] || { echo "SHA256 MISMATCH: got $got want $want" >&2; exit 1; }

echo "== docker load"
img=$(gunzip -c "$file" | docker load | sed -n 's/^Loaded image: //p' | tail -1)
[ -n "$img" ] || { echo "docker load reported no image" >&2; exit 1; }
target="$REGISTRY/$img"
docker tag "$img" "$target"
docker push "$target"
echo "== pushed $target"

if [ -n "${PREPULL_HOST:-}" ]; then
  ssh "$PREPULL_HOST" "docker pull '$target'"
fi
echo "Next: set this tag as the sandbox runner image in your code-interpreter deployment (README, 'Deploy')."
