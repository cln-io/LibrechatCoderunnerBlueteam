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
t eztools           sh -c 'for x in MFTECmd PECmd AmcacheParser AppCompatCacheParser SBECmd JLECmd LECmd RECmd RBCmd EvtxECmd; do timeout 60 $x --help 2>&1 | grep -qi csv || { echo "$x failed or hung: $(timeout 60 $x --help 2>&1 | tail -2)"; exit 1; }; done'
t goresym           sh -c "GoReSym /usr/local/bin/GoReSym | grep -q BuildId"
t unifiedlog        unifiedlog_iterator --help
t trivy-offline-db  sh -c 'mkdir -p tv && echo "Django==1.11.0" > tv/requirements.txt && trivy fs --scanners vuln -q tv | grep -q CVE-'
t ref-data          sh -c "ref-data | grep -q cisa-kev && python3 -c \"import maxminddb; print(maxminddb.open_database('/usr/share/blueteam/ref/dbip-asn-lite.mmdb').get('8.8.8.8'))\" | grep -qi google"
t dissect           sh -c "target-query --list | grep -qi prefetch && python3 -c 'from dissect.target import Target'"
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

# --- blueteam8: the documented forms (TOOLS.md) of every command that failed in the blueteam7 tool-by-tool test.
# Inputs: synthetic Windows artefacts (smoke-gen-win.py), a carving blob (2 images), x86 shellcode, signed DLLs already
# in the image, a small Argus file. A check that fails here means TOOLS.md documents a command that does not work.
t gen-win           python3 /mnt/data/smoke-gen-win.py /tmp/smoke/w
W=/tmp/smoke/w
PE=$(ls $PY/../lib/python3*/site-packages/vtrace/platforms/windll/amd64/symsrv.dll 2>/dev/null | head -1)   # MS-signed (2014)
printf '\061\300\303' > sc.bin   # xor eax,eax; ret
t gen-carve         python3 -c "
import io, os; from PIL import Image
def im(f, c): b = io.BytesIO(); Image.new('RGB', (64, 48), c).save(b, f); return b.getvalue()
j, p = im('JPEG', (200, 30, 30)), im('PNG', (30, 200, 30))
open('carve.img', 'wb').write(os.urandom(4096) + j + bytes(4096) + p + bytes(4096)); open('carve.png', 'wb').write(p)"
# windows
t hayabusa-doc      sh -c "hayabusa dfir-timeline -d $W/logs -o /tmp/smoke/hb.csv </dev/null >hb.log 2>&1; grep -q Mimikatz /tmp/smoke/hb.csv || { tail -2 hb.log; exit 1; }"
t hayabusa-oldname  sh -c "hayabusa csv-timeline -d w/logs -o hb2.csv -q -K </dev/null >/dev/null && grep -q Mimikatz hb2.csv && hayabusa dfir-timeline -d w/logs -o hb.jsonl -t jsonl -q -K </dev/null >/dev/null && grep -q Mimikatz hb.jsonl"   # wrapper: old name, relative paths
t target-query-doc  sh -c "target-query -s -f prefetch,amcache,shimcache,runkeys,services,tasks,evtx $W/win 2>tq.err | grep -q \"name='Updater'\" || { tail -2 tq.err; exit 1; }"
t recmd-batch       sh -c "timeout 120 RECmd -d $W/win --bn /usr/local/lib/eztools/RECmd/RECmd/BatchExamples/Kroll_Batch.reb --csv /tmp/smoke/recmd --nl >recmd.log 2>&1; cat /tmp/smoke/recmd/*.csv 2>/dev/null | grep -q evil.exe || { tail -2 recmd.log; exit 1; }"
t regipy-plugins    sh -c "regipy-plugins-run $W/win/Windows/System32/config/SOFTWARE -o /tmp/smoke/rg.json --continue-on-error >rg.log 2>&1; grep -q evil.exe /tmp/smoke/rg.json || { tail -2 rg.log; exit 1; }"
t dissect-sru       sh -c "gunzip -c /usr/share/blueteam/test/SRUDB.dat.gz > s.dat && [ \"\$(dissect-sru -p application s.dat | wc -l)\" = 203 ]"   # public dissect.target test file
# malware / binaries
t speakeasy-sc      sh -c "speakeasy -t sc.bin --raw --arch x86 -o /tmp/smoke/sc.json >se.log 2>&1; grep -q 'Finished emulating' se.log && test -s /tmp/smoke/sc.json || { tail -2 se.log; exit 1; }"   # --no-mp is the default now
s0=$(date +%s)
t speakeasy-pe      sh -c "timeout 60 speakeasy -t $PE -o /tmp/smoke/se.json >sp.log 2>&1; python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))' /tmp/smoke/se.json || { tail -2 sp.log; exit 1; }"
echo "INFO speakeasy-pe took $(( $(date +%s) - s0 )) s"   # 4 s in the blueteam8 jail (2026-12-16): timeout 60
t readpe-H          sh -c "readpe -H $PE | grep -q 'Magic number'"
t openssl-req       sh -c "openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=smoke 2>/dev/null && openssl x509 -in c.pem -noout -subject | grep -q CN=smoke"
t ca-default        python3 -c "import ssl; assert len(ssl.create_default_context().get_ca_certs()) > 100"   # /usr/lib/ssl/cert.pem is real now
t osslsigncode-ms   sh -c "osslsigncode verify -in $PE | grep -q 'Signature verification: ok'"   # MS 2014 signature, signer expired: needs TSA + roots
t osslsigncode-ez   sh -c "osslsigncode verify -in /usr/local/lib/eztools/JLECmd/JLECmd.dll | grep -q 'Signature verification: ok'"   # Sectigo R46 chain
t redress           sh -c "redress info /usr/local/bin/yq | grep -q 'Compiler.*1\.27'"   # yq v4.54.3 is go1.27.3 (GoReSym cannot read it)
t binref-zstd       sh -c "printf 'zstd data\n' | zstd -c > d.zst && emit d.zst | r.zstd | grep -q 'zstd data'"   # r.zstd exits 0 on failure: grep
cat > binref-deps.py <<'EOF'
# every optional dependency a refinery unit asks for is installed, except the ones left out on purpose
import re, os, importlib.metadata as md, refinery
skip = {'pikepdf', 'pymupdf', 'xdis', 'decompyle3', 'uncompyle6', 'python-idb', 'smda', 'icicle-emu', 'orjson'}
root = os.path.dirname(refinery.__file__); miss = set()
for dp, _, fs in os.walk(root):
    for f in fs:
        if f.endswith('.py'):
            for m in re.finditer(r"(?:Requires|dependency)\(\s*['\"]([A-Za-z0-9_.\-]+)", open(os.path.join(dp, f), encoding='utf8').read()):
                try: md.version(m.group(1))
                except md.PackageNotFoundError:
                    if m.group(1) not in skip: miss.add(m.group(1))
assert not miss, sorted(miss)
EOF
t binref-deps       python3 binref-deps.py
# disk / carving
t foremost          sh -c "foremost -i carve.img -o fm >/dev/null && ls fm/jpg/*.jpg && cmp fm/png/*.png carve.png"
t scalpel           sh -c "scalpel -o sc carve.img >/dev/null && ls sc/jpg-*/*.jpg && cmp sc/png-*/*.png carve.png"
t photorec-doc      sh -c "rm -rf /tmp/rec.1; TERM=dumb photorec /log /d /tmp/rec /cmd carve.img partition_none,fileopt,everything,enable,search >/dev/null 2>&1; ls /tmp/rec.1 2>/dev/null | grep -q jpg"   # bare blob: check the input first if this fails
t tsk-e01           sh -c 'head -c 4194304 /dev/zero > e.raw && python3 -c "import struct;b=bytearray(open(\"e.raw\",\"rb\").read());struct.pack_into(\"<B3sB3sII\",b,446,0,b\"\0\0\0\",6,b\"\0\0\0\",2048,4096);b[510:512]=b\"\x55\xaa\";open(\"e.raw\",\"wb\").write(b)" && ewfacquire -q -u -t /tmp/smoke/e -f encase6 -c none -C C -D d -e e -E 1 -N n e.raw >/dev/null 2>&1 && img_stat e.E01 | grep -q "Image Type:.*ewf" && mmls e.E01 | grep -q "DOS FAT16"'   # segfaulted in blueteam7
# network
t nfpcapd-nfdump    sh -c "mkdir -p /tmp/smoke/nf && nfpcapd -r t.pcap -w /tmp/smoke/nf >nfp.log 2>&1 || { tail -2 nfp.log; exit 1; }; ! grep -i legacy nfp.log && nfdump -r \"\$(ls /tmp/smoke/nf/nfcapd.* | head -1)\" | grep -q 'total flows: 2'"   # blueteam10: -w (-l is legacy); DIR must exist
base64 -d > f.argus <<'B64'
hRAAIAAAAADlcVDLAAAAAAAAAAAAAAABayKCTgAD8GRrIoJOAAPy0QUAAAAABQA8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP////8VEAA0AAAAAQIBAQXAAAIBwAACAgYA
nEAAUAAAAwIZBWsigk05m5q4ayKCTTmmZHAQAQECATYBNjAFAiAAAAADAAAAAwAAAAAAAALDAAAAAGsigk05m5q4AAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAACAAAAAABrIoJNOaZkcAAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAACAAEgAAAAAASAADA0AAAQBAAAEAIAAAAwAAAAIAAAACFRAAEgAAAAECAQEFwAACAcAAAjURABTpADUAAAMBGQNrIoJNOakI
OBABBgIAAQBIMAAAAUgAAQJAAAEAIAAAAwAAAAIAAAAAFRAANAAAAAECAQEFwAACAcAAAgIGAJxBAFAAAAMCGQVrIoJNOa6h0Gsi
gk05sMyAEAEBAgE2ATYwBQIgAAAAAwAAAAMAAAAAAAAAjgAAAABrIoJNOa6h0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAACAAAgAAAAAAayKCTTmwzIAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgABIAAAAAAEgAAwNAAAEA
QAABACAAAAMAAAACAAAAAhUQABIAAAABAgEBBcAAAgHAAAI1EQAU6gA1AAADARkDayKCTTmzCrgQAQYCAAEASDAAAAFIAAECQAAB
ACAAAAMAAAACAAAAABUQADQAAAABAgEBBcAAAgHAAAICBgCcQgBQAAADAhkFayKCTTm3GchrIoJNOblf0BABAQIBNgE2MAUCIAAA
AAMAAAADAAAAAAAAAJUAAAAAayKCTTm3GcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAIAAAAAAGsigk05
uV/QAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAASAAAAAABIAAMDQAABAEAAAQAgAAADAAAAAgAAAAIVEAAS
AAAAAQIBAQXAAAIBwAACNREAFOsANQAAAwEZA2sigk05u2NwEAEGAgABAEgwAAABSAABAkAAAQAgAAADAAAAAgAAAAA=
B64
t ra-argus          sh -c "ra -r f.argus -n | grep -q 192.0.2.53"   # argus file made outside the sandbox (argus itself cannot run here)
# detection / data
t sigma-targets     sh -c "for x in lucene eql esql; do sigma convert -t \$x -p ecs_windows r.yml >/dev/null || exit 1; done; sigma convert -t elastalert -p sysmon r.yml >/dev/null && sigma convert -t splunk_spl2 -p splunk_windows r.yml >/dev/null"
t sigma-splunk-win  sh -c "sigma convert -t splunk -p sysmon -p splunk_windows r.yml | grep -q 'WinEventLog:Microsoft-Windows-Sysmon/Operational'"
t sigma-sqlite-logs python3 -c "
import subprocess, sqlite3
q = subprocess.run(['sigma', 'convert', '-t', 'sqlite', 'r.yml'], capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]
c = sqlite3.connect(':memory:'); c.execute('create table logs(Image text)')
c.executemany('insert into logs values (?)', [(r'C:\x\evil.exe',), (r'C:\x\good.exe',)])
rows = c.execute(q).fetchall(); assert len(rows) == 1 and 'evil' in rows[0][0], (q, rows)"
t tldextract-offline sh -c "[ ! -f /usr/share/blueteam/ref/public_suffix_list.dat ] || { python3 -c \"import tldextract; print(tldextract.extract('a.b.evil.co.uk').suffix)\" 2>tld.err | grep -qx co.uk && [ ! -s tld.err ]; }"
t gpg-inspect       sh -c "gpg --batch --print-md SHA256 r.yml >/dev/null && gpg --batch --yes --store -o g.store r.yml && gpg --batch --list-packets g.store | grep -q literal"
t rnp               sh -c "mkdir -p /tmp/smoke/rnp /tmp/smoke/rnp2 && rnpkeys --homedir /tmp/smoke/rnp --generate-key --userid s@example.invalid --password pw >/dev/null 2>&1 && rnpkeys --homedir /tmp/smoke/rnp --export-key --secret s@example.invalid > sec.asc && rnpkeys --homedir /tmp/smoke/rnp --export-key s@example.invalid > pub.asc && echo hi > rm.txt && rnp --homedir /tmp/smoke/rnp2 --keyfile pub.asc -e -r s@example.invalid rm.txt --output rm.gpg && rnp --homedir /tmp/smoke/rnp2 --keyfile sec.asc --password pw -d rm.gpg --output - | grep -q hi && rnp --homedir /tmp/smoke/rnp2 --keyfile sec.asc --password pw --sign rm.txt --output rm.sig && rnp --homedir /tmp/smoke/rnp2 --keyfile pub.asc --verify rm.sig --source rm.txt"   # key work without gpg-agent
t john-sha512crypt  sh -c 'echo "bob:$(openssl passwd -6 -salt cd letmein)" > jh6; printf "winter\nletmein\n" > jw6; HOME=$PWD john --format=crypt --wordlist=jw6 jh6 >/dev/null 2>&1; HOME=$PWD john --format=crypt --show jh6 | grep -q "^bob:letmein"'
# --- blueteam9: every command changed or added in TOOLS.md/SKILL.md after the blueteam8 tool-by-tool test
t sigma-spl2-doc    sh -c "sigma convert -t splunk_spl2 -p sysmon -p splunk_windows r.yml | grep -q 'WinEventLog:Microsoft-Windows-Sysmon/Operational'"   # bare -t splunk_spl2 fails (needs pipelines)
t redress-types     sh -c "[ \"\$(redress types struct /usr/local/bin/yq | wc -l)\" -gt 100 ] && redress types all /usr/local/bin/yq | grep -q Type"   # types needs a kind
# TSK by absolute path, from Python with an absolute path, and sorter (hardcodes /usr/bin): libewf is linked first now
t gen-fat-e01       python3 -c "
import struct
B, SPC, RES, NF, RENT, TOT, FSZ = 512, 4, 4, 2, 512, 65536, 64
img = bytearray((2048 + TOT) * B); struct.pack_into('<B3sB3sII', img, 446, 0, b'\0\0\0', 6, b'\0\0\0', 2048, TOT); img[510:512] = b'\x55\xaa'
v = 2048 * B; bs = bytearray(512); bs[0:3] = b'\xeb\x3c\x90'; bs[3:11] = b'MSDOS5.0'
struct.pack_into('<HBHBHHBHHHII', bs, 11, B, SPC, RES, NF, RENT, 0, 0xF8, FSZ, 32, 64, 2048, TOT)
struct.pack_into('<BBBI11s8s', bs, 36, 0x80, 0, 0x29, 0x1234, b'SMOKE      ', b'FAT16   '); bs[510:512] = b'\x55\xaa'; img[v:v + 512] = bs
for k in range(NF): struct.pack_into('<HHH', img, v + (RES + k * FSZ) * B, 0xFFF8, 0xFFFF, 0xFFFF)
data = b'smoke tsk file\n' * 10; root = v + (RES + NF * FSZ) * B; e = bytearray(32); e[0:11] = b'HELLO   TXT'
struct.pack_into('<BBBHHHHHHHI', e, 11, 0x20, 0, 0, 0, 0x5990, 0x5990, 0, 0, 0x5990, 2, len(data)); img[root:root + 32] = e
img[root + RENT * 32:root + RENT * 32 + len(data)] = data; open('f.raw', 'wb').write(img)"
t tsk-e01-abspath   sh -c 'ewfacquire -q -u -t /tmp/smoke/f -f encase6 -c deflate:fast -C C -D d -e e -E 1 -N n f.raw >/dev/null 2>&1 && /usr/bin/mmls f.E01 | grep -q "DOS FAT16" && /usr/bin/fls -o 2048 f.E01 | grep -q HELLO.TXT'   # segfaulted in blueteam8 (only PATH wrappers)
t tsk-e01-python    python3 -c "
import subprocess
r = subprocess.run(['/usr/bin/fls', '-o', '2048', '/tmp/smoke/f.E01'], capture_output=True, text=True); assert r.returncode == 0 and 'HELLO.TXT' in r.stdout, r
i = r.stdout.split('HELLO.TXT')[0].split()[-1].rstrip(':')
r = subprocess.run(['/usr/bin/icat', '-o', '2048', '/tmp/smoke/f.E01', i], capture_output=True); assert r.stdout.startswith(b'smoke tsk file'), r"
t tsk-sorter-e01    sh -c "mkdir -p /tmp/smoke/sort && sorter -d /tmp/smoke/sort -o 2048 f.E01 2>&1 | grep -q 'All files have been saved'"
# carvers: exact sizes where the shipped rules allow it (scalpel: JFIF jpg without a thumbnail, png, pdf ending at %%EOF; foremost: jpg, png, bmp, zip)
t gen-carve9        python3 -c "
import io, os, zipfile; from PIL import Image
def im(f, c):
    b = io.BytesIO(); i = Image.new('RGB', (160, 120), c)
    for x in range(160): i.putpixel((x, x % 120), (x, 0, 255 - x))
    i.save(b, f); return b.getvalue()
z = io.BytesIO(); zf = zipfile.ZipFile(z, 'w', zipfile.ZIP_DEFLATED); zf.writestr('a.txt', 'smoke zip ' * 50); zf.close()
S = {'jpg': im('JPEG', (200, 30, 30)), 'png': im('PNG', (30, 200, 30)), 'pdf': im('PDF', (30, 30, 200)), 'bmp': im('BMP', (90, 90, 10)), 'zip': z.getvalue()}
assert S['pdf'].endswith(b'%%EOF'), S['pdf'][-8:]
blob = bytearray(os.urandom(4096))
for k, v in S.items(): blob += bytes((-len(blob)) % 65536) + v; open('c9.' + k, 'wb').write(v)
open('carve9.img', 'wb').write(blob + bytes(65536))"
cat > carved.py <<'EOF2'
# carved.py DIR EXT... : every listed source c9.EXT has a byte-identical carved file under DIR
import hashlib, os, sys
got = {hashlib.md5(open(os.path.join(d, f), 'rb').read()).hexdigest() for d, _, fs in os.walk(sys.argv[1]) for f in fs}
bad = [e for e in sys.argv[2:] if hashlib.md5(open('c9.' + e, 'rb').read()).hexdigest() not in got]
assert not bad, 'not carved byte-exact: %s' % bad
EOF2
t scalpel-exact     sh -c "scalpel -o sc9 carve9.img >/dev/null 2>&1; python3 carved.py sc9 jpg png pdf"
t foremost-doc      sh -c "foremost -t jpg,png,bmp,pdf,zip,exe -i carve9.img -o fm9 >/dev/null 2>&1; python3 carved.py fm9 jpg png bmp zip && ls fm9/pdf/*.pdf >/dev/null"
t rnp-detach        sh -c "mkdir -p /tmp/smoke/rnp3 && echo detach > rd.txt && rnp --homedir /tmp/smoke/rnp3 --keyfile sec.asc --password pw --sign --detach rd.txt --output rd.sig && rnp --homedir /tmp/smoke/rnp3 --keyfile pub.asc --verify rd.sig --source rd.txt && echo tampered >> rd.txt && ! rnp --homedir /tmp/smoke/rnp3 --keyfile pub.asc --verify rd.sig --source rd.txt"   # keys from the rnp check
t zeek-cut-tsv      sh -c "mkdir -p /tmp/smoke/zt && cd /tmp/smoke/zt && zeek -C -r /tmp/smoke/t.pcap && zeek-cut query < dns.log | grep -q evil.example"
# --- blueteam10: the commands corrected after the blueteam9 documentation audit (test-results/blueteam9/)
t yr-forge-w        sh -c "yr scan -w /usr/share/blueteam/rules/yara/yara-rules-full.yar eicar.com 2>yr.err | grep -q Eicar && n=\$(wc -c < yr.err) && echo \"stderr \$n bytes\" && [ \$n -lt 51200 ]"   # without -w: 2.4 MB of warnings
t target-query-sru  sh -c "S=/tmp/smoke/srut/Windows/System32; mkdir -p \$S/sru \$S/config && cp s.dat \$S/sru/SRUDB.dat && n0=\$(target-query -s -f sru.application /tmp/smoke/srut 2>/dev/null | wc -l) && cp $W/win/Windows/System32/config/SOFTWARE $W/win/Windows/System32/config/SYSTEM \$S/config/ && target-query -s -f sru.application /tmp/smoke/srut >tqs.out 2>tqs.err; n=\$(wc -l < tqs.out); echo \"db alone \$n0, with hives \$n records\"; [ \$n0 = 0 ] && [ \$n = 203 ] && grep -q \"hostname='WS-TEST01'\" tqs.out"   # s.dat from dissect-sru, hives from gen-win
t tsk-split-raw     sh -c "split -b 10M -a 3 --numeric-suffixes=1 f.raw fs. && /usr/bin/mmls fs.001 | grep -q 'DOS FAT16' && fls -o 2048 -i raw fs.001 fs.002 fs.003 fs.004 | grep -q HELLO.TXT && tsk_imageinfo fs.001 | grep -q 'TSK Support: Yes' && sigfind -o 510 55AA fs.001 | grep -q 'Block: 0'"   # f.raw from gen-fat-e01
# the baked list must not document forms known to fail (prints the offending line)
t tools-md-lint     sh -c "! grep -nE 'csv-timeline|-t elasticsearch|lucene / elasticsearch|SrumECmd -f|target-query -f|^- openssl, gpg|OPENSSL_CONF=/dev/null|foremost -c /dev/null|types\|source FILE|splunk_spl2 RULE|foremost -t [a-z,]*doc|-i split|--detach-sign|nfpcapd -r F.pcap -l|yr scan RULES|\(Go 1\.27\+\)|sru.application FOLDER|\(exact sizes\)|JFIF jpg, png, pdf|--list-packets print|/tmp/pr/rec|^- Mail stores: readpst' /usr/share/blueteam/TOOLS.md"

echo "---- $fail failure(s)"
exit "$fail"
