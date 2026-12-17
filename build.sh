#!/usr/bin/env bash
# Build the blue-team sandbox-runner image. Runs ON an amd64 Linux builder with internet
# (remote-build.sh can drive it over ssh). Self-contained: fetches upstream
# LibreChat-AI/code-interpreter at the pinned commit, applies blueteam/blueteam.patch, builds,
# smoke-tests the exact rootfs, builds the final image, writes out/<image>.tar.gz + .sha256.
#
#   ./build.sh [TAG_SUFFIX]                    default suffix: blueteam12
#   BLUETEAM_VOL_SYMBOLS=1 ./build.sh          + volatility3 symbol packs (~1 GB more)
#   BLUETEAM_CLAMAV_DB=0   ./build.sh          no ClamAV signatures
#   BLUETEAM_SURICATA_RULES=0 ./build.sh       no ET Open rules
#   BLUETEAM_TMPFS_SIZE=4g ./build.sh          workspace size (RAM tmpfs holding every session's /mnt/data), default 16g;
#                                              see "Sizing for a smaller host" in README.md
#   UPSTREAM_DIR=/path/to/code-interpreter ./build.sh   use an existing checkout instead of cloning
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
kit="$here/blueteam"
SHA=c7bf37d6977dffcccc687e29c0b1514036c24e63          # upstream v1.11.0
UPSTREAM_URL=https://github.com/LibreChat-AI/code-interpreter.git
SUFFIX=${1:-blueteam12}
IMG=librechat-ai/code-interpreter-sandbox-runner:sha-${SHA:0:7}-$SUFFIX
OUT=${OUT:-$here/out}

[ "$(uname -m)" = x86_64 ] || echo "WARNING: not an x86_64 host: the build runs under emulation and will take hours" >&2
# DOCKER="sudo docker" when the login user is not in the docker group (remote-build.sh detects this)
read -ra D <<< "${DOCKER:-docker}"
"${D[@]}" buildx version >/dev/null 2>&1 || { echo "docker buildx missing: run bootstrap-builder.sh" >&2; exit 1; }
# own BuildKit in a container: current BuildKit regardless of the daemon's age, cache kept separate
BUILDER=${BUILDER:-blueteam-sandbox}
"${D[@]}" buildx inspect "$BUILDER" >/dev/null 2>&1 || "${D[@]}" buildx create --name "$BUILDER" --driver docker-container >/dev/null

# ---- upstream source at the pinned commit
src=${UPSTREAM_DIR:-$here/.cache/code-interpreter}
if [ ! -d "$src/.git" ]; then
  mkdir -p "$src"
  git -C "$src" init -q
  git -C "$src" remote add origin "$UPSTREAM_URL"
fi
if [ "$(git -C "$src" rev-parse -q --verify "$SHA^{commit}" 2>/dev/null)" != "$SHA" ]; then
  git -C "$src" fetch -q --depth 1 origin "$SHA"
fi

# ---- clean build tree = upstream + patch + kit
work=$(mktemp -d)
# Always remove the work tree and the temporary <tag>-rootfs image, also when a step fails.
trap 'rm -rf "$work"; "${D[@]}" image rm "$IMG-rootfs" >/dev/null 2>&1 || true' EXIT
git -C "$src" archive "$SHA" | tar -x -C "$work"
(cd "$work" && git apply "$kit/blueteam.patch")
# Workspace size: the patch says 16g; BLUETEAM_TMPFS_SIZE overrides it at build time.
TMPFS_SIZE=${BLUETEAM_TMPFS_SIZE:-16g}
case "$TMPFS_SIZE" in *[!0-9mg]*|''|[mg]*) echo "BLUETEAM_TMPFS_SIZE must look like 4g or 2048m" >&2; exit 1;; esac
sed -i "s/size=16g tmpfs \/tmp/size=$TMPFS_SIZE tmpfs \/tmp/; s/Mounted tmpfs (16g)/Mounted tmpfs ($TMPFS_SIZE)/" "$work/api/src/entrypoint.sh"
grep -q "size=$TMPFS_SIZE tmpfs /tmp" "$work/api/src/entrypoint.sh" || { echo "tmpfs size patch failed" >&2; exit 1; }
mkdir -p "$work/blueteam"
cp "$kit"/{apt-packages.txt,install-tools.sh,requirements.lock,TOOLS.md,smoke.sh,jailshim.c,scapy-patch.py} "$work/blueteam/"

args=(--builder "$BUILDER" --platform linux/amd64 -f api/Dockerfile
      --build-arg BLUETEAM_CLAMAV_DB="${BLUETEAM_CLAMAV_DB:-1}"
      --build-arg BLUETEAM_SURICATA_RULES="${BLUETEAM_SURICATA_RULES:-1}"
      --build-arg BLUETEAM_VOL_SYMBOLS="${BLUETEAM_VOL_SYMBOLS:-0}")

cd "$work"
echo "== [1/3] rootfs stage (for the smoke test)  $(date -u +%T)"
"${D[@]}" buildx build "${args[@]}" --target sandbox-rootfs-image -t "$IMG-rootfs" --load .

echo "== [2/3] smoke test INSIDE the jail (nsjail args + seccomp policy from the shipped nsjail.ts), on the rootfs that becomes the VM disk  $(date -u +%T)"
# Every tool must work with only /usr, /pkgs and /tmp, no /etc, under upstream's seccomp policy: see blueteam/jail-test.sh.
# timeout: a tool that hangs in the jail (as .NET did) must fail the build, not block it.
timeout 1700 "${D[@]}" run --rm --privileged -v "$kit/smoke.sh:/smoke.sh:ro" -v "$kit/smoke-gen-win.py:/smoke-gen-win.py:ro" \
  -v "$kit/jail-test.sh:/jail-test.sh:ro" "$IMG-rootfs" sh /jail-test.sh /sandbox-rootfs \
  || { echo "SMOKE TEST FAILED: fix blueteam/, rerun (layers are cached). Final image NOT built." >&2; exit 1; }

echo "== [3/3] final image $IMG  $(date -u +%T)"
"${D[@]}" buildx build "${args[@]}" --target sandbox-runner-default -t "$IMG" --load .
"${D[@]}" image rm "$IMG-rootfs" >/dev/null || true

mkdir -p "$OUT"
name="$(echo "$IMG" | tr '/:' '__').tar.gz"
"${D[@]}" save "$IMG" | gzip > "$OUT/$name"
(cd "$OUT" && sha256sum "$name" > "$name.sha256")
cat <<EOF

== DONE  $(date -u +%T)
  $IMG
  $(du -h "$OUT/$name" | cut -f1)  $OUT/$name
Next: README.md section "Deploy".
EOF
