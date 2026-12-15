#!/usr/bin/env python3
"""Peel Invoice_Viewer.js statically (no execution) and check every answer-key IOC appears.
Usage: python validate.py files/Invoice_Viewer.js [outdir]
Writes layer2_cmdline.txt, layer3.ps1, layer4.ps1 into outdir (default /tmp/peel)."""
import base64
import gzip
import os
import re
import sys

src = open(sys.argv[1], encoding="utf-8").read()
out = sys.argv[2] if len(sys.argv) > 2 else "/tmp/peel"
os.makedirs(out, exist_ok=True)

# layer 1: emulate the JScript helpers
off = int(re.search(r"var _0xk = (\d+);", src).group(1))
dec = lambda arr: "".join(chr(int(x) - off) for x in arr.split(","))
fcc = re.findall(r"_0xd\(\[([\d,]+)\]\)", src)
print("[L1] fromCharCode strings:", [dec(a) for a in fcc])
rev = re.search(r'_0xr\("([^"]+)"\)', src).group(1)[::-1]
print("[L1] reversed string:", repr(rev))
slots = re.findall(r'"([A-Za-z0-9+/=]{20,})"', src)
idx = [int(i) for i in re.search(r"var _0xi = \[([\d,]+)\];", src).group(1).split(",")]
enc = "".join(slots[i][::-1] for i in idx)
cmd = dec(fcc[0]) + rev + enc
open(f"{out}/layer2_cmdline.txt", "w").write(cmd)
print("[L2] command line:", cmd[:60] + "...", f"({len(cmd)} chars)")

# layer 2 -> 3: base64 UTF-16LE
l3 = base64.b64decode(cmd.split("-enc ")[1]).decode("utf-16-le")
open(f"{out}/layer3.ps1", "w").write(l3)
print("[L3]", l3[:40] + " ... " + l3[-160:])

# layer 3 -> 4: base64 + gzip
blob = re.search(r"\$q='([^']+)'", l3).group(1)
l4 = gzip.decompress(base64.b64decode(blob)).decode()
open(f"{out}/layer4.ps1", "w").write(l4)
print("[L4] final payload:\n" + l4)

checks = {
    "L1 powershell": "powershell" in [dec(a) for a in fcc],
    "L1 WScript.Shell": "WScript.Shell" in [dec(a) for a in fcc],
    "L2 -nop -w hidden -enc": "powershell -nop -w hidden -enc " in cmd,
    "L3 FromBase64String": "[Convert]::FromBase64String" in l3,
    "L3 GzipStream": "IO.Compression.GzipStream" in l3,
    "L4 C2": "https://cdn-sync.invoice-viewer.test/api/v2/beacon" in l4,
    "L4 download": "https://cdn-sync.invoice-viewer.test/static/upd.dll" in l4,
    "L4 UA": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko InvSync/2.4" in l4,
    "L4 mutex": "Global\\IVW-7f3a9c21-sync" in l4,
    "L4 schtasks": 'schtasks /create /f /sc onlogon /rl limited /tn "InvSync Update Helper"' in l4,
    "L4 Invoke-WebRequest": "Invoke-WebRequest -Uri $cfg.dl" in l4,
    "L4 rundll32": "rundll32.exe \"$env:APPDATA\\Microsoft\\Sync\\upd.dll\",DllRegisterServer" in l4,
    "L4 inert guard": "if ($false) {" in l4,
    "no non-.test URL": all(u.split("/")[2].endswith(".test") for u in re.findall(r"https?://[^\s'\"]+", l4)),
}
for k, v in checks.items():
    print(("PASS " if v else "FAIL ") + k)
sys.exit(0 if all(checks.values()) else 1)
