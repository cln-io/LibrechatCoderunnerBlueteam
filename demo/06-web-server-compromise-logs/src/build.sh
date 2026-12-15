#!/bin/sh
# Rebuild files/webserver_logs.zip from scratch (deterministic, seeded).
set -e
cd "$(dirname "$0")/.."
rm -rf files && mkdir files
docker run --rm -v "$PWD":/w -w /w python:3.13-slim python3 -I src/gen_logs.py files
