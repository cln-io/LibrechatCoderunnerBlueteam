#!/bin/sh
# Rebuild files/ from scratch (stdlib python, run in a throwaway container).
set -e
cd "$(dirname "$0")/.."
rm -rf files && mkdir files
docker run --rm -v "$PWD":/w -w /w python:3.13-slim python -I src/gen.py files
