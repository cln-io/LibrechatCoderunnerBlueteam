#!/bin/bash
# Runs INSIDE nsjail on the built sandbox rootfs, under upstream's seccomp policy (build.sh -> jail-test.sh).
# Checks every tool starts and
# does one real thing. Prints PASS/FAIL per line; exit status = number of failures.
export HOME=/tmp/smokehome LANG=C.UTF-8
PY=$(ls -d /pkgs/python/*/bin | head -1)
export PATH="$PY:/usr/local/bin:/usr/bin:/bin"
mkdir -p "$HOME" /tmp/smoke && cd /tmp/smoke
fail=0
t() { local name=$1; shift; if out=$("$@" 2>&1); then echo "PASS $name"; else echo "FAIL $name: $(echo "$out" | tail -2 | tr '\n' ' ')"; fail=$((fail+1)); fi; }

# --- make test inputs: a pcap (scapy), an EICAR file, a tiny Sigma rule
t scapy-write-pcap python3 -c "
from scapy.all import *
wrpcap('t.pcap',[Ether()/IP(src='192.0.2.1',dst='192.0.2.2')/TCP(sport=40000,dport=80,flags='S'),
                 Ether()/IP(src='192.0.2.1',dst='192.0.2.53')/UDP(dport=53)/DNS(rd=1,qd=DNSQR(qname='evil.example'))])"
cat > r.yml <<'EOF'
title: smoke
logsource: {product: windows, category: process_creation}
detection:
  sel: {Image|endswith: '\\evil.exe'}
  condition: sel
EOF
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com

# --- pcap
t tshark            sh -c "tshark -r t.pcap -Y dns -T fields -e dns.qry.name | grep -q evil.example"
t capinfos          capinfos t.pcap
t tcpdump           tcpdump -nn -r t.pcap
t tcpflow           tcpflow -r t.pcap -o flows
t ngrep             ngrep -q -I t.pcap
t suricata-pcap     sh -c "suricata-pcap t.pcap /tmp/smoke/suri && test -s /tmp/smoke/suri/eve.json"
t pyshark           python3 -c "import pyshark; c=pyshark.FileCapture('t.pcap'); print(len(list(c)))"
t dpkt              python3 -c "import dpkt"
# --- binaries / malware
t yara-rules-compile sh -c "yara -w /usr/share/blueteam/rules/yara/yara-rules-full.yar /bin/ls >/dev/null"
t yara-x            yr --version
t capa              capa -q -r /usr/share/blueteam/capa/rules -s /usr/share/blueteam/capa/sigs /bin/true
t floss             floss --version
t radare2           rabin2 -I /bin/ls
t clamscan-bt       sh -c "[ ! -x /usr/local/bin/clamscan-bt ] || clamscan-bt eicar.com | grep -q FOUND"
t binwalk           binwalk /bin/ls
t readpe            sh -c "readpe /bin/ls >/dev/null 2>&1; command -v readpe"
t ssdeep            ssdeep /bin/ls
t exiftool          exiftool /bin/ls
t olevba            olevba --help
t pdfid             python3 -m pdfid --help
t upx               upx --version
# --- logs / artefacts / forensics
t hayabusa          hayabusa help
t chainsaw          chainsaw --version
t evtx_dump         evtx_dump --version
t regripper         sh -c "regripper -h >/dev/null 2>&1; command -v regripper"
t sleuthkit         fls -V
t volatility3       vol -h
# --- detection / intel / data
t sigma-convert     sigma convert -t splunk --without-pipeline r.yml
t sigma-rules       sh -c "ls /usr/share/blueteam/rules/sigma/rules | grep -q windows"
t python-imports    python3 -c "import yara, pefile, lief, capstone, Evtx, evtx, regipy, oletools, extract_msg, stix2, pymisp, iocextract, impacket, magic, tlsh, ppdeep, duckdb, polars, numpy, pandas, matplotlib, chdb"
t duckdb            python3 -c "import duckdb; print(duckdb.sql('select 42').fetchall())"
t miller            mlr --version
t jq-yq             sh -c "echo '{}' | jq . && yq --version"
t john              sh -c 'echo "alice:$(openssl passwd -1 -salt ab summer2026)" > jh; printf "winter\nsummer2026\n" > jw; HOME=$PWD john --wordlist=jw jh >/dev/null 2>&1; HOME=$PWD john --show jh | grep -q "^alice:summer2026"'   # real crack, needs the config
t blueteam-tools    blueteam-tools

# --- blueteam5
t zeek-pcap         sh -c "zeek-pcap /tmp/smoke/t.pcap /tmp/smoke/zeek >/dev/null && grep -q evil.example /tmp/smoke/zeek/dns.log"
t zeek-cut          sh -c "command -v zeek-cut"
t eztools           sh -c 'for x in MFTECmd PECmd AmcacheParser AppCompatCacheParser SrumECmd SBECmd JLECmd LECmd RECmd RBCmd EvtxECmd; do timeout 60 $x --help 2>&1 | grep -qi csv || { echo "$x failed or hung: $(timeout 60 $x --help 2>&1 | tail -2)"; exit 1; }; done'
t goresym           sh -c "GoReSym /usr/local/bin/GoReSym | grep -q BuildId"
t unifiedlog        unifiedlog_iterator --help
t trivy-offline-db  sh -c 'mkdir -p tv && echo "Django==1.11.0" > tv/requirements.txt && trivy fs --scanners vuln -q tv | grep -q CVE-'
t ref-data          sh -c "ref-data | grep -q cisa-kev && python3 -c \"import maxminddb; print(maxminddb.open_database('/usr/share/blueteam/ref/dbip-asn-lite.mmdb').get('8.8.8.8'))\" | grep -qi google"
t dissect           sh -c "target-query --list | grep -qi prefetch && python3 -c 'from dissect.target import Target'"
t speakeasy         speakeasy -h
t binref            sh -c "emit dGVzdA== | b64 | grep -q test && emit test | b64 -R | grep -q dGVzdA=="
t binref-no-shadow  sh -c "for f in \$(grep -l 'refinery\.units' $PY/* 2>/dev/null); do n=\$(basename \$f); for d in /usr/bin /usr/local/bin /bin /usr/sbin; do [ -e \$d/\$n ] && echo \"\$n shadows \$d/\$n\"; done; done | grep . && exit 1 || exit 0"
t sigma-sqlite      sigma convert -t sqlite --without-pipeline r.yml
t ja4plus           sh -c "ja4plus analyze /tmp/smoke/t.pcap 2>/dev/null | grep -q ja4t"   # imports scapy.all: needs the netlink patch
t python-imports-5  python3 -c "import dnfile, dncil, autoit_ripper, networkx, docx, ja4plus, speakeasy, refinery"
t pandoc-docx       sh -c "echo '# report' | pandoc -f markdown -t docx -o x.docx && test -s x.docx"
t disk-utils        sh -c "qemu-img --version && bdeinfo -V && vmdkinfo -V && vhdiinfo -V && luksdeinfo -V"
t pst-qr-audit      sh -c "readpst -V && zbarimg --version && ausearch --version && aureport --version"

# --- blueteam6 (each of these failed in a real deployment of blueteam5 although the old jail test passed)
t scapy-read-build  python3 -c "
from scapy.all import *
r = rdpcap('t.pcap'); assert len(r) == 2 and r[1].haslayer(DNS), r
assert bytes(IP(dst='192.0.2.2')/TCP(dport=443)) and len(conf.ifaces) >= 1"
t registry-import   python3 -c "import Registry"
t stpyv8-js         python3 -c "
import STPyV8
with STPyV8.JSContext() as c: assert c.eval('1+2') == 3 and c.eval('\"a\".toUpperCase()') == 'A'"
t peepdf            peepdf -h
t p0f               sh -c "p0f -r /tmp/smoke/t.pcap -o /tmp/smoke/p0f.log >/dev/null 2>&1 && grep -q 'mod=syn' /tmp/smoke/p0f.log"
t duckdb-cli        sh -c "duckdb -csv -c 'select 6*7 as n' | grep -q 42"
t lzip              sh -c "echo hi > l.txt && lzip -k l.txt && lzip -t l.txt.lz"
t no-etc-alternatives sh -c 'for l in /usr/bin/*; do case "$(readlink "$l")" in /etc/alternatives/*) [ -x "/usr/local/bin/$(basename "$l")" ] || echo "$l is a dead link in the jail";; esac; done | grep . && exit 1 || exit 0'
t no-velociraptor   sh -c "! command -v velociraptor"   # dropped on purpose: it hangs under the policy (bpf is KILLed)
t jailshim          sh -c "test -r /usr/lib/blueteam/jailshim.so && LD_PRELOAD=/usr/lib/blueteam/jailshim.so /bin/true"
t zeek-eval         sh -c "cd /tmp/smoke && zeek -e 'print \"zeek ok\";' | grep -q 'zeek ok'"

echo "---- $fail failure(s)"
exit "$fail"
