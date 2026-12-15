#!/bin/sh
# Rebuild files/incident.pcap from scratch (deterministic, fixed seed).
set -e
cd "$(dirname "$0")/.."
mkdir -p files
docker run --rm -v "$PWD":/w -w /w python:3.12-slim sh -c \
  "pip install -q --root-user-action=ignore scapy==2.6.1 && python3 src/gen_pcap.py files/incident.pcap"
ls -l files/incident.pcap
