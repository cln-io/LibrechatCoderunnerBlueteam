#!/bin/bash
# Rebuilds files/usb_stick.img.gz from scratch. Needs only Docker.
# Privileged is required for the FUSE (ntfs-3g) mount inside the container.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf files && mkdir files
docker run --rm --privileged -v "$PWD":/w -w /w debian:trixie-slim bash /w/src/build_image.sh
# validation (sleuthkit on the E01), output in src/validate.out
docker run --rm -v "$PWD":/w -w /w debian:trixie-slim bash /w/src/validate.sh | tee src/validate.out
