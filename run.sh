#!/usr/bin/env bash
# Entry point ON THE BUILDER. Everything it needs is in this folder (/srv/librechat_sandbox).
#
#   ./run.sh [TAG_SUFFIX]      build + test + upload to Send, in tmux session 'sandbox' (default suffix blueteam12)
#   ./run.sh --fg [SUFFIX]     same, in the foreground
#   ./run.sh --status          running / exit code, last log lines, Send details (URL hidden)
#   ./run.sh --log             follow the log (Ctrl-C stops following only)
#
# Settings: environment, or KEY=value lines in ./run.env (optional, keep it mode 600):
#   NO_SEND=1                       build only
#   SEND_HOST=https://send.example.org/   Send server (required unless NO_SEND=1)
#   SEND_DOWNLOADS=3 SEND_EXPIRY=7d   see send.sh
#   BLUETEAM_CLAMAV_DB=1 BLUETEAM_SURICATA_RULES=1 BLUETEAM_VOL_SYMBOLS=0 BLUETEAM_TMPFS_SIZE=16g BUILDER=...   see build.sh
#   DOCKER="sudo docker"            auto-detected (plain docker if allowed, else sudo)
# Output: out/<image>.tar.gz(.sha256), out/SEND.txt (Send URL = secret), build.log, build.rc.
# Then: import-image.sh on a host that can push to your registry.
set -euo pipefail
cd "$(dirname "$0")"

case "${1:-}" in
  --status)
    echo "state: $(cat build.rc 2>/dev/null || echo 'never run')"
    tmux has-session -t sandbox 2>/dev/null && echo "tmux session 'sandbox' alive (attach: tmux attach -t sandbox)"
    tail -n 15 build.log 2>/dev/null | sed -E 's/#[A-Za-z0-9_-]{20,}/#<key>/g'
    [ -f out/SEND.txt ] && sed -n -E 's/^(file|sha256|downloads|expiry|uploaded)=/  \1: /p' out/SEND.txt
    exit 0;;
  --log) exec tail -n +1 -f build.log;;
esac

if [ "${1:-}" != --fg ]; then
  [ "$(cat build.rc 2>/dev/null)" = running ] && tmux has-session -t sandbox 2>/dev/null \
    && { echo "already running: ./run.sh --status | --log" >&2; exit 1; }
  tmux kill-session -t sandbox 2>/dev/null || true
  ( umask 077; : > build.log ); chmod 600 build.log; echo running > build.rc
  tmux new -d -s sandbox "$(printf '%q' "$PWD/run.sh") --fg $(printf '%q ' "$@")"
  echo "started in tmux 'sandbox'.  ./run.sh --log  |  ./run.sh --status  |  tmux attach -t sandbox"
  exit 0
fi
shift
suffix=${1:-blueteam12}

if [ -f run.env ]; then set -a; . ./run.env; set +a; fi
if [ "${NO_SEND:-0}" != 1 ] && [ -z "${SEND_HOST:-}" ]; then
  echo "SEND_HOST is not set (Send server URL, in run.env or the environment), or set NO_SEND=1" >&2; echo 1 > build.rc; exit 1
fi
if [ -z "${DOCKER:-}" ]; then
  if docker info >/dev/null 2>&1; then DOCKER=docker
  elif sudo -n docker info >/dev/null 2>&1; then DOCKER="sudo docker"
  else echo "cannot run docker (neither docker nor sudo -n docker)" >&2; echo 1 > build.rc; exit 1; fi
fi
export DOCKER

echo running > build.rc
set +e
(
  set -e
  echo "== run.sh $suffix  docker='$DOCKER'  send=$([ "${NO_SEND:-0}" = 1 ] && echo no || echo yes)  $(date -u +%FT%TZ)"
  ./build.sh "$suffix"
  [ "${NO_SEND:-0}" = 1 ] || ./send.sh
) 2>&1 | tee -a build.log
rc=${PIPESTATUS[0]}
echo "$rc" > build.rc
echo "== finished rc=$rc  $(date -u +%FT%TZ)" | tee -a build.log
exit "$rc"
