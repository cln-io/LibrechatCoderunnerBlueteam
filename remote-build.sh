#!/usr/bin/env bash
# Drive the whole build from your workstation:  ./remote-build.sh user@host [TAG_SUFFIX]
#   1. bootstraps the node if needed (docker + buildx + tmux, dedicated folder REMOTE_DIR)
#   2. syncs this folder (~100 KB) there
#   3. starts ./run.sh there (build.sh + send.sh in tmux, survives a dropped ssh), streams the log
#      The folder on the builder is self-contained: you can also ssh in and run ./run.sh yourself.
#   4. copies out/SEND.txt (Send link + sha256) back to ./out; the 3 GB tarball stays on the builder
#      unless FETCH_TARBALL=1
# Options (env): SSH_OPTS="-i ~/.ssh/key", REMOTE_DIR (default /srv/librechat_sandbox),
#   NO_SEND=1 (skip upload), SEND_HOST (Send server URL, required unless NO_SEND=1), SEND_DOWNLOADS / SEND_EXPIRY (see send.sh),
#   BUILDER (buildx builder name), BLUETEAM_VOL_SYMBOLS / BLUETEAM_CLAMAV_DB / BLUETEAM_SURICATA_RULES / BLUETEAM_TMPFS_SIZE (see build.sh).
set -euo pipefail
host=${1:?usage: remote-build.sh user@host [TAG_SUFFIX]}
suffix=${2:-blueteam12}
here=$(cd "$(dirname "$0")" && pwd)
RD=${REMOTE_DIR:-/srv/librechat_sandbox}
ssh_opts=(-o ServerAliveInterval=30 -o StrictHostKeyChecking=accept-new ${SSH_OPTS:-})
r() { ssh "${ssh_opts[@]}" "$host" "$@"; }
q() { printf '%q' "$1"; }
qRD=$(q "$RD")

if ! r "command -v docker >/dev/null && test -w $qRD && sudo -n docker buildx version >/dev/null 2>&1"; then
  echo "== bootstrapping builder ($RD)"
  r "REMOTE_DIR=$qRD bash -s" < "$here/bootstrap-builder.sh"
fi

echo "== syncing to $host:$RD"
rsync -a --delete -e "ssh ${ssh_opts[*]}" \
  --exclude .git --exclude out --exclude .cache --exclude 'build.log' --exclude 'build.rc' --exclude 'run.env' \
  "$here/" "$host:$RD/"

# settings -> run.env on the builder (mode 600; only what you set here, run.sh has the defaults)
{
  for n in NO_SEND SEND_HOST SEND_DOWNLOADS SEND_EXPIRY BLUETEAM_VOL_SYMBOLS BLUETEAM_CLAMAV_DB BLUETEAM_SURICATA_RULES BLUETEAM_TMPFS_SIZE BUILDER DOCKER; do
    if [ -n "${!n:-}" ]; then printf '%s=%q\n' "$n" "${!n}"; fi
  done
} | r "umask 077; cat > $qRD/run.env"

r "$qRD/run.sh $(q "$suffix")"

# follow the log until build.rc changes (Ctrl-C only stops following; the build continues in tmux)
r "cd $qRD; tail -n +1 -f build.log & t=\$!; while [ \"\$(cat build.rc)\" = running ]; do sleep 10; done; sleep 2; kill \$t"
rc=$(r "cat $qRD/build.rc")
[ "$rc" = 0 ] || { echo "FAILED (rc=$rc); log: ssh $host cat $RD/build.log" >&2; exit 1; }

mkdir -p "$here/out"
if [ "${NO_SEND:-0}" != 1 ]; then
  rsync -a -e "ssh ${ssh_opts[*]}" "$host:$RD/out/SEND.txt" "$here/out/SEND.txt"
  chmod 600 "$here/out/SEND.txt"
  echo "== Send link + sha256 in out/SEND.txt (the URL contains the key: keep it private)"
  sed -n -E 's/^(file|sha256|downloads|expiry)=/  \1: /p' "$here/out/SEND.txt"
fi
if [ "${FETCH_TARBALL:-0}" = 1 ]; then
  rsync -a --progress -e "ssh ${ssh_opts[*]}" --include '*.tar.gz*' --exclude '*' "$host:$RD/out/" "$here/out/"
fi
echo "== done. Import: REGISTRY=... ./import-image.sh \"\$(sed -n 's/^url=//p' out/SEND.txt)\" \$(sed -n 's/^sha256=//p' out/SEND.txt)"
