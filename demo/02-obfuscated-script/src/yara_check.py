#!/usr/bin/env python3
"""Show the follow-up prompt ('write a YARA rule') is feasible: example rule must hit the sample, miss a benign JS."""
import sys
import yara

RULE = r'''
rule JS_Dropper_InvoiceViewer_Family
{
    meta:
        description = "WSH JScript dropper: charcode+offset decoder, reversed chunks, hidden encoded PowerShell (training family)"
    strings:
        $dec   = /String\.fromCharCode\(\w+\[\w+\]\s*-\s*\w+\)/
        $rev   = ".split(\"\").reverse().join(\"\")"
        $flags = "cne- neddih w- pon-"           // " -nop -w hidden -enc " reversed
        $ps7   = "119,118,126,108,121,122,111,108,115,115"   // "powershell" with +7 offset
        $axo   = "new ActiveXObject("
    condition:
        filesize < 200KB and $dec and $rev and $axo and ($flags or $ps7)
}
'''
r = yara.compile(source=RULE)
hit = r.match(sys.argv[1])
benign = r.match(data=b'function add(a,b){return a+b;}\nvar s="hello".split("").reverse().join("");\n')
print("YARA on sample:", [m.rule for m in hit])
print("YARA on benign JS:", [m.rule for m in benign])
sys.exit(0 if hit and not benign else 1)
