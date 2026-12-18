# Blue-team tools in this sandbox

Offline only: the sandbox has NO network (no lookups, no downloads, no live capture).
Uploaded files are in /mnt/data (also the working directory and $HOME); write outputs there.
Use absolute paths. Scratch space: /tmp (wiped after every call). Run `blueteam-tools` to print this list.

## PCAP / network
- tshark -r F.pcap [-Y filter] [-T fields -e ...] [-q -z io,phs | conv,tcp | http,tree | dns,tree]
- capinfos, editcap, mergecap, text2pcap (wireshark-common); tcpdump -r F.pcap -nn
- suricata-pcap F.pcap [OUTDIR]   -> eve.json + fast.log with ET Open rules (baked at build time)
  HOME_NET is RFC1918: ET rules for $EXTERNAL_NET -> $HOME_NET fire only when the victim has a private address
- tcpflow -r F.pcap -o OUT (reassemble streams), ngrep -I F.pcap PATTERN, chaosreader F.pcap, p0f -r F.pcap (OS fingerprint)
- mkdir -p DIR; nfpcapd -r F.pcap -w DIR (pcap -> flows), then nfdump -r DIR/nfcapd.<time>; ra -r F.argus: argus files made elsewhere only
- zeek-pcap F.pcap [OUTDIR]       -> Zeek 9 logs as JSON lines (conn.log, dns.log, http.log, ssl.log, files.log, x509.log ...);
  DuckDB: select * from read_json_auto('/mnt/data/zeek-out/conn.log'). zeek-cut needs TSV logs: `zeek -C -r /mnt/data/F.pcap`
  in an empty folder, then zeek-cut id.orig_h query answers < dns.log
- ja4plus analyze F.pcap [--format json] (JA4 / JA4S / JA4H / JA4X / JA4SSH / JA4T fingerprints)
- Python: scapy, dpkt, pyshark (uses tshark), dnslib, impacket (protocol parsing). scapy here is offline only:
  rdpcap / wrpcap / build and dissect packets work; there are no interfaces or routes (give IP(src=...) yourself)

## Malware / binary triage
- file, strings, xxd, hexyl, binwalk, upx -d, readpe -H|-i (pev; -h needs dos|coff|optional), pescan, peldd
- osslsigncode verify -in F (Mozilla + Microsoft + Sectigo roots, timestamp checked; revocation NOT checked offline)
- yara RULES FILE; yr scan -w RULES FILE (YARA-X; -w hides a 2.4 MB warning flood); YARA Forge: /usr/share/blueteam/rules/yara/yara-rules-full.yar
- capa -r /usr/share/blueteam/capa/rules -s /usr/share/blueteam/capa/sigs FILE   (capabilities -> ATT&CK)
- floss FILE (obfuscated/stack strings), r2 / rabin2 / rasm2 (radare2), cstool (capstone)
- clamscan-bt FILE (ClamAV with baked signatures, needs ~1 GB RAM)
- ssdeep, hashdeep, Python: pefile, lief, pyelftools, capstone, ppdeep, tlsh, python-magic, yara-python
- Office/PDF/mail: olevba / oleid / rtfobj / mraptor (oletools), msoffcrypto-tool, python3 -m pdfid, peepdf,
  qpdf, mutool, exiftool, exiv2, extract_msg, mail-parser, ripmime, munpack (mraptor exit 2 = macro OK, 20 = SUSPICIOUS)
- Installers: innoextract, msiextract (msitools), autoit-ripper (compiled AutoIt -> script)
- speakeasy -t FILE [-o report.json]; shellcode: add --raw --arch x86|x64 (emulation + API log, nothing is executed)
- Binary Refinery: ~390 small units chained with pipes, e.g. emit FILE | carve -s b64 | b64 | xor KEY | peek (`binref KEYWORD`
  searches units; zstd/lz4/brotli/rev/nop/lzma/lzip are r.zstd, r.lz4 ... here; r.lz4/r.lzip only decompress)
- Go: redress info|packages|source FILE, redress types struct|interface|all FILE (any Go version); GoReSym FILE (Go <= 1.26)
- .NET: Python dnfile / dncil (metadata, IL)

## Windows logs / artefacts
- hayabusa dfir-timeline -d /mnt/data/logs -o /mnt/data/timeline.csv (Sigma EVTX triage; -t jsonl: JSON lines; `hayabusa help`)
- chainsaw hunt /mnt/data/logs -s /usr/share/blueteam/rules/sigma/rules --mapping /usr/share/blueteam/chainsaw/mappings/sigma-event-logs-all.yml
- evtx_dump F.evtx -o jsonl; evtxexport; Python: evtx, python-evtx
- Registry: regripper -r HIVE -p PLUGIN, regfexport, python-registry, regipy (regipy-plugins-run HIVE -o OUT.json --continue-on-error)
- esedbexport -t OUT F (ESE databases), lnkinfo, msiecfexport, olecfexport, vshadowinfo, fvdeinfo
- SRUM: dissect-sru [-p PROVIDER] [-j] SRUDB.dat (raw ids/times). PROVIDER: application, application_timeline, network_data,
  network_connectivity, energy_usage[_lt], energy_estimator, push_notifications, vfu, sdp_*_provider; unknown name or absent table
  = NO output, no error. Resolved names/times: target-query -s -f sru.application DIR with DIR/Windows/System32/sru/SRUDB.dat
  AND the SOFTWARE hive (+ SYSTEM for the hostname) in DIR/Windows/System32/config/ (DB alone: no records). SrumECmd needs Windows
- Eric Zimmerman tools (.NET 10), all write CSV with --csv OUTDIR:
  MFTECmd -f '$MFT' ($MFT, $J, $LogFile, $Boot), PECmd -d PREFETCHDIR, AmcacheParser -f Amcache.hve,
  AppCompatCacheParser -f SYSTEM, SBECmd -d HIVEDIR (shellbags), JLECmd -d DIR (jump lists), LECmd -d DIR (LNK),
  RECmd -d DIR --bn /usr/local/lib/eztools/RECmd/RECmd/BatchExamples/Kroll_Batch.reb (or DFIRBatch.reb), RBCmd (recycle bin),
  EvtxECmd -d EVTXDIR (event logs normalised with its event maps)
- dissect: works on disk images, VM disks and collections directly, no mounting (target-query needs -s, else binary output):
  target-info IMAGE ; target-query -s -f prefetch,amcache,shimcache,runkeys,services,tasks,evtx IMAGE (-j: JSON lines; the
  first line per record type is a {"_type": "recorddescriptor"} schema line: filter on _type) ;
  target-query --list (all artefact functions) ; target-fs IMAGE ls / ; target-fs IMAGE cp PATH -o /mnt/data/out
  (reads E01, raw, VMDK, VHD/VHDX, QCOW2, folders, UAC/KAPE-style collections; BitLocker / LUKS with a key; a plain
  tar of a Windows tree is NOT seen as Windows: extract it and give the folder; do NOT use target-mount)

## Disk / carving
- sleuthkit (mmls, fls, icat, tsk_recover, mactime, sorter -d DIR: mkdir DIR first ...) on raw, E01 (also split), VMDK, VHD,
  VHDX; not QCOW2 (qemu-img convert first). Split raw: give F.001 (segments found), or -i raw F.001 F.002 ... (tsk_imageinfo,
  sigfind: F.001 / F.E01 alone); ewfinfo / ewfexport, testdisk, dc3dd, dcfldd
- Carve to /tmp (many files): TERM=dumb photorec /log /d /tmp/rec /cmd IMG partition_none,fileopt,everything,enable,search
  (files land in /tmp/rec.1; most sizes exact; a tif came out padded); foremost -t jpg,png,bmp,pdf,zip,exe -i IMG -o /tmp/fm (no -t: all types;
  Word/Excel only as -t ole, size not exact); scalpel -o /tmp/sc IMG (own rules: -c FILE): png exact; JFIF jpg exact unless
  it embeds a thumbnail (then cut at the thumbnail); pdf ends at its first %%EOF (trailing newline lost: hash differs);
  Exif jpg, gif may carry trailing bytes; pst/ost = 500 MB chunk from the header; no bmp/tif/zip/doc rules
- Archives: 7z, unar, cabextract, zstd, lz4, lzip, brotli, cpio, rpm2cpio, xz
- VM disks / encrypted volumes: qemu-img info|convert, vmdkinfo, vhdiinfo, qcowinfo, bdeinfo (BitLocker),
  luksdeinfo, fsapfsinfo, vslvminfo (info/export only: nothing can be mounted in the sandbox)
- Mail stores: mkdir -p OUTDIR; readpst -o OUTDIR F.pst (PST/OST -> mbox / eml)
- macOS / iOS unified logs: unifiedlog_iterator --mode log-archive --input F.logarchive --output out.jsonl --format jsonl
- Linux audit logs: ausearch -if audit.log -i ..., aureport -if audit.log
- QR codes in images: zbarimg FILE.png

## Detection engineering / intel
- sigma convert -t splunk -p sysmon -p splunk_windows RULE.yml (Sysmon source + EventCode); same pipelines for -t splunk_spl2;
  lucene / eql / esql (with -p ecs_windows), elastalert (with -p sysmon); rules: /usr/share/blueteam/rules/sigma
- sigma convert -t sqlite RULE.yml   (SQL over a table named logs: load the JSON events into table `logs` in SQLite / DuckDB)
- trivy rootfs DIR | trivy fs --scanners vuln,secret DIR | trivy image --input IMAGE.tar | trivy sbom ...
  (offline: vulnerability DB baked at build time, see the date in `head -4 /usr/local/bin/trivy`)
- Reference data in /usr/share/blueteam/ref (run `ref-data` for the list and the fetch date of each file):
  cisa-kev.json, epss.csv.gz, attack-enterprise.json (ATT&CK STIX), lolbas.json, loldrivers.json, hijacklibs.json,
  lolrmm.json, gtfobins/, tor-exit-nodes.txt, public_suffix_list.dat, aws-ip-ranges.json, gcp-ip-ranges.json,
  dbip-city-lite.mmdb + dbip-asn-lite.mmdb (Python maxminddb; say "IP Geolocation by DB-IP" when you show results)
- Python: pysigma, stix2, pymisp (parse MISP JSON offline), mitreattack-python, iocextract, ioc-finder,
  tldextract (offline: uses the baked public_suffix_list.dat), dnspython

## Memory
- vol -f IMAGE PLUGIN (volatility3). NO symbol tables: windows.* / linux.* / mac.* plugins fail unless the user uploads the
  ISF (.json.xz) for that kernel: vol -s /mnt/data/symbols -f IMAGE windows.pslist; banners.Banners needs none

## Data
- duckdb (CLI: duckdb -csv -c "select ... from read_json_auto('F')"; also the Python module) / polars / pandas, sqlite3,
  mlr (miller), jq, yq, xmlstarlet, rg (ripgrep), dot (graphviz)
- openssl (e.g. openssl req -x509 -newkey rsa:2048 -nodes -keyout K -out C -subj /CN=x)
- gpg: --import PUB.asc, --verify SIG FILE, --list-packets, symmetric -d (--pinentry-mode loopback --passphrase P). No gpg-agent:
  --import, and --list-packets on an encrypted file, print agent errors and exit 2 but work. Secret-key work: rnp, rnpkeys (mkdir -p /tmp/rnp; always
  --homedir /tmp/rnp): rnp --keyfile PUB.asc -e F -r UID --output F.gpg | rnp --keyfile KEY.asc --password P -d F.gpg --output OUT
  | rnp --keyfile KEY.asc --password P --sign --detach F --output F.sig | rnp --keyfile PUB.asc --verify F.sig --source F
  | rnpkeys --generate-key --userid 'N <e@x>' --password P ; rnpkeys --export-key [--secret] UID > KEY.asc
- john --wordlist=W HASHES; john --show HASHES (core 1.9.0: crypt(3) only: md5crypt, sha512crypt with --format=crypt; small list
  /usr/share/john/password.lst; raw MD5 is read as LM, never cracks; Office: msoffcrypto-tool, zip: pyzipper, in a loop)
- Reports: pandoc IN.md -o OUT.docx (also html); Python python-docx, openpyxl, matplotlib, networkx
- Stego: steghide, stegseek FILE WORDLIST (no rockyou: the user's list or /usr/share/john/password.lst), outguess

The same list grouped by use, with a link to every project, is in the [blog post](https://cln.io/blog/building-a-blue-team-code-sandbox-for-librechat-on-self-hosted-models/).
