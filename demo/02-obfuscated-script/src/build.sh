#!/usr/bin/env bash
# Rebuild files/Invoice_Viewer.js from scratch and validate it (Docker only, nothing installed on the host).
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf files && mkdir files

# 1. generate (stdlib python, deterministic)
docker run --rm -v "$PWD":/w -w /w python:3.12-slim python src/gen_dropper.py files/Invoice_Viewer.js

# 2. validate with plain python: peel all layers statically, check every IOC
docker run --rm -v "$PWD":/w -w /w python:3.12-slim python src/validate.py files/Invoice_Viewer.js /tmp/peel

# 3. validate with binary-refinery (independent second route) + a YARA rule (follow-up prompt feasibility)
docker run --rm -v "$PWD":/w:ro -w /w python:3.12-slim bash -c '
  set -e
  pip install -q --root-user-action=ignore binary-refinery yara-python >/dev/null 2>&1
  python src/validate.py files/Invoice_Viewer.js /tmp/peel >/dev/null
  echo "== refinery: layer2 cmdline -> layer3 (b64 | u16) =="
  emit /tmp/peel/layer2_cmdline.txt | resub "^.*-enc " "" | b64 | u16 | tee /tmp/l3.txt | peek -l3 -W60 2>/dev/null || true
  echo "== refinery: layer3 -> layer4 (carve b64 | b64 | decompress) =="
  emit /tmp/l3.txt | carve -l -t1 b64 | b64 | decompress > /tmp/l4.txt
  grep -E "invoice-viewer\.test|InvSync|IVW-|InvSync Update Helper|upd\.dll|rundll32" /tmp/l4.txt
  python src/yara_check.py files/Invoice_Viewer.js
'
# 4. JScript syntax check + third route: let node build the string (launch branch is dead code, no ActiveXObject in node)
docker run --rm -v "$PWD":/w:ro -w /w node:22-alpine sh -c 'node --check files/Invoice_Viewer.js && node -e "eval(require(\"fs\").readFileSync(\"files/Invoice_Viewer.js\",\"utf8\")+\";console.log(_0xcmd.slice(0,50), _0xcmd.length)\")"'

ls -l files/
