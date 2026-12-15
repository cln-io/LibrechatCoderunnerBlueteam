#!/usr/bin/env bash
# Upload the built image tarball to a Send server (timvisee/send; SEND_HOST, required) with ffsend.
# Runs on the builder after build.sh (remote-build.sh calls it). Writes out/SEND.txt:
#   the share URL (contains the decryption key after '#': treat it like a password),
#   the file name and its sha256, for import-image.sh.
#
#   ./send.sh [FILE.tar.gz]                 default: newest out/*.tar.gz
#   SEND_DOWNLOADS=3 SEND_EXPIRY=7d ./send.sh   server allows downloads 1,2,3,4,5,20,50,100;
#                                               expiry 1d, 7d, 30d, 1y; max 20 GB per file
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
SEND_HOST=${SEND_HOST:?set SEND_HOST to your Send server URL, e.g. https://send.example.org/ (in run.env or the environment)}
SEND_DOWNLOADS=${SEND_DOWNLOADS:-3}
SEND_EXPIRY=${SEND_EXPIRY:-7d}
FFSEND_VERSION=v0.2.77
FFSEND_SHA256=ebd14a67c46e7d744ce84677f057d9dc07abc884eaa8f70d68a9e59d27357313   # linux-x64-static, verified 2026-12-11

file=${1:-$(ls -t "$here"/out/*.tar.gz 2>/dev/null | head -1)}
[ -f "$file" ] || { echo "no tarball to send (run build.sh first)" >&2; exit 1; }

ff="$here/.cache/ffsend-$FFSEND_VERSION"
if [ ! -x "$ff" ]; then
  mkdir -p "$here/.cache"
  curl -fsSL --retry 5 -o "$ff.tmp" \
    "https://github.com/timvisee/ffsend/releases/download/$FFSEND_VERSION/ffsend-$FFSEND_VERSION-linux-x64-static"
  echo "$FFSEND_SHA256  $ff.tmp" | sha256sum -c - >/dev/null || { echo "ffsend SHA256 mismatch" >&2; rm -f "$ff.tmp"; exit 1; }
  chmod +x "$ff.tmp" && mv "$ff.tmp" "$ff"
fi

sha=$(sha256sum "$file" | cut -d' ' -f1)
echo "== uploading $(basename "$file") ($(du -h "$file" | cut -f1)) to $SEND_HOST  [downloads $SEND_DOWNLOADS, expiry $SEND_EXPIRY]"
args=(upload --host "$SEND_HOST" --downloads "$SEND_DOWNLOADS" --expiry-time "$SEND_EXPIRY" --no-interact --quiet)
url=$("$ff" "${args[@]}" "$file")

# check it is really there before reporting success
"$ff" exists --no-interact "$url" | grep -q 'Exists: true' || { echo "upload not found on server" >&2; exit 1; }

cat > "$here/out/SEND.txt" <<EOF
url=$url
file=$(basename "$file")
sha256=$sha
downloads=$SEND_DOWNLOADS
expiry=$SEND_EXPIRY
uploaded=$(date -u +%FT%TZ)
EOF
chmod 600 "$here/out/SEND.txt"
# never print the URL: everything printed ends up in build.log on the shared builder
echo "== sent. URL (secret) and sha256 in $here/out/SEND.txt (mode 600)"
echo "   import: REGISTRY=... ./import-image.sh \"\$(grep ^url= SEND.txt | cut -d= -f2-)\" $sha"
