#!/usr/bin/env bash
# One-time setup of the builder (Ubuntu 24.04 / Debian 12-13 / Amazon Linux 2023, x86_64). Run as the
# login user (uses sudo). remote-build.sh runs this automatically when docker or REMOTE_DIR is missing.
# Creates the dedicated working folder REMOTE_DIR (default /srv/librechat_sandbox), owned by you.
set -euo pipefail
RD=${REMOTE_DIR:-/srv/librechat_sandbox}
[ "$(uname -m)" = x86_64 ] || { echo "needs an x86_64 instance (not Graviton/arm64)" >&2; exit 1; }

if command -v apt-get >/dev/null; then
  missing=$(for c in git rsync curl tmux; do command -v $c >/dev/null || echo $c; done)
  if [ -n "$missing" ]; then                              # leave a shared box alone if all is there
    sudo apt-get update -qq
    sudo apt-get install -y -qq $missing ca-certificates >/dev/null
  fi
  if ! command -v docker >/dev/null; then curl -fsSL https://get.docker.com | sudo sh; fresh_docker=1; fi
elif command -v dnf >/dev/null; then                      # Amazon Linux 2023
  command -v docker >/dev/null || fresh_docker=1
  sudo dnf install -y -q git rsync tmux docker
  sudo systemctl enable --now docker
else
  echo "unsupported distro: install docker+buildx, git, rsync, tmux yourself" >&2; exit 1
fi
# buildx: present on most installs; add it system-wide if not (does not touch the engine)
if ! sudo docker buildx version >/dev/null 2>&1; then
  sudo mkdir -p /usr/local/lib/docker/cli-plugins
  sudo curl -fsSL -o /usr/local/lib/docker/cli-plugins/docker-buildx \
    https://github.com/docker/buildx/releases/download/v0.39.1/buildx-v0.39.1.linux-amd64
  sudo chmod +x /usr/local/lib/docker/cli-plugins/docker-buildx
fi
# only on a docker we installed ourselves; on an existing (shared) box, build.sh just uses sudo docker
[ "${fresh_docker:-0}" = 1 ] && sudo usermod -aG docker "$USER"

sudo mkdir -p "$RD"
sudo chown "$USER:" "$RD"
free_gb=$(df -BG --output=avail "$RD" | tail -1 | tr -dc 0-9)
[ "$free_gb" -ge 60 ] || echo "WARNING: only ${free_gb} GB free under $RD; the build wants ~60 GB" >&2
echo "builder ready: $RD (new ssh session needed for the docker group)"
