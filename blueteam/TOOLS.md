# Blue-team tools in this sandbox

Offline only: the sandbox has NO network (no lookups, no downloads, no live capture).
Uploaded files are in /mnt/data (also the working directory and $HOME); write outputs there.
Use absolute paths. Scratch space: /tmp (wiped after every call). Run `blueteam-tools` to print this list.

## PCAP / network
- tshark -r F.pcap [-Y filter] [-T fields -e ...] [-q -z io,phs | conv,tcp | http,tree | dns,tree]
- capinfos, editcap, mergecap, text2pcap (wireshark-common); tcpdump -r F.pcap -nn
- suricata-pcap F.pcap [OUTDIR]   -> eve.json + fast.log with ET Open rules (baked at build time)
- tcpflow -r F.pcap -o OUT (reassemble streams), ngrep -I F.pcap PATTERN, chaosreader F.pcap
- nfdump -r nfcapd.file, ra -r F.argus (argus-client), p0f -r F.pcap (passive OS fingerprint)
- zeek-pcap F.pcap [OUTDIR]       -> Zeek 9 logs as JSON lines (conn.log, dns.log, http.log, ssl.log, files.log, x509.log ...);
  query them with DuckDB: select * from read_json_auto('/mnt/data/zeek-out/conn.log'). zeek-cut for TSV logs.
- ja4plus analyze F.pcap [--format json] (JA4 / JA4S / JA4H / JA4X / JA4SSH / JA4T fingerprints)
- Python: scapy, dpkt, pyshark (uses tshark), dnslib, impacket (protocol parsing). scapy here is offline only:
  rdpcap / wrpcap / build and dissect packets work; there are no interfaces or routes (give IP(src=...) yourself)

## Malware / binary triage
- file, strings, xxd, hexyl, binwalk, upx -d, readpe / pescan / peldd (pev), osslsigncode verify
- yara RULES FILE; yr scan RULES FILE (YARA-X); rules: /usr/share/blueteam/rules/yara/yara-rules-full.yar (YARA Forge)
- capa -r /usr/share/blueteam/capa/rules -s /usr/share/blueteam/capa/sigs FILE   (capabilities -> ATT&CK)
- floss FILE (obfuscated/stack strings), r2 / rabin2 / rasm2 (radare2), cstool (capstone)
- clamscan-bt FILE (ClamAV with baked signatures, needs ~1 GB RAM)
- ssdeep, hashdeep, Python: pefile, lief, pyelftools, capstone, ppdeep, tlsh, python-magic, yara-python
- Office/PDF/mail: olevba / oleid / rtfobj / mraptor (oletools), msoffcrypto-tool, python3 -m pdfid, peepdf,
  qpdf, mutool, exiftool, exiv2, extract_msg, mail-parser, ripmime, munpack
- Installers: innoextract, msiextract (msitools), autoit-ripper (compiled AutoIt -> script)
- speakeasy -t FILE [-o report.json]   (emulates Windows PE / shellcode and logs API calls: emulation, nothing is executed)
- Binary Refinery: ~390 small units chained with pipes, e.g. emit FILE | carve -s b64 | b64 | xor KEY | peek
  (units zstd/lz4/brotli/rev/nop/lzma/lzip are named r.zstd, r.lz4 ... here; `binref KEYWORD` searches units)
- GoReSym FILE (Go binaries: version, build info, functions, types, even when stripped)
- .NET: Python dnfile / dncil (metadata, IL)

## Windows logs / artefacts
- hayabusa csv-timeline -d /mnt/data/logs -o /mnt/data/timeline.csv   (Sigma-based EVTX triage, own rules)
- chainsaw hunt /mnt/data/logs -s /usr/share/blueteam/rules/sigma/rules --mapping /usr/share/blueteam/chainsaw/mappings/sigma-event-logs-all.yml
- evtx_dump F.evtx -o jsonl; evtxexport; Python: evtx, python-evtx
- Registry: regripper (RegRipper), regfexport, Python: regipy, python-registry
- esedbexport (ESE/SRUM), lnkinfo, msiecfexport, olecfexport, vshadowinfo, fvdeinfo
- Eric Zimmerman tools (.NET 10), all write CSV with --csv OUTDIR:
  MFTECmd -f '$MFT' ($MFT, $J, $LogFile, $Boot), PECmd -d PREFETCHDIR, AmcacheParser -f Amcache.hve,
  AppCompatCacheParser -f SYSTEM, SrumECmd -f SRUDB.dat -r SOFTWARE, SBECmd -d HIVEDIR (shellbags),
  JLECmd -d DIR (jump lists), LECmd -d DIR (LNK), RECmd (registry, batch files in /usr/local/lib/eztools/RECmd), RBCmd (recycle bin),
  EvtxECmd -d EVTXDIR (event logs normalised with its event maps)
- dissect: works on disk images, VM disks and collections directly, no mounting:
  target-info IMAGE ; target-query -f prefetch,amcache,shimcache,runkeys,services,tasks,evtx IMAGE ;
  target-query --list (all artefact functions) ; target-fs IMAGE ls / ; target-fs IMAGE cp PATH -o /mnt/data/out
  (reads E01, raw, VMDK, VHD/VHDX, QCOW2, UAC and other collection archives; BitLocker / LUKS with a key; do NOT use target-mount)

## Disk / carving
- sleuthkit (mmls, fls, icat, tsk_recover, mactime), ewfinfo / ewfexport, photorec / testdisk,
  foremost, scalpel, dc3dd, dcfldd
- Archives: 7z, unar, cabextract, zstd, lz4, lzip, brotli, cpio, rpm2cpio, xz
- VM disks / encrypted volumes: qemu-img info|convert, vmdkinfo, vhdiinfo, qcowinfo, bdeinfo (BitLocker),
  luksdeinfo, fsapfsinfo, vslvminfo (info/export only: nothing can be mounted in the sandbox)
- Mail stores: readpst -o OUTDIR F.pst (PST/OST -> mbox / eml)
- macOS / iOS unified logs: unifiedlog_iterator --mode log-archive --input F.logarchive --output out.jsonl --format jsonl
- Linux audit logs: ausearch -if audit.log -i ..., aureport -if audit.log
- QR codes in images: zbarimg FILE.png

## Detection engineering / intel
- sigma convert -t splunk -p sysmon RULE.yml   (also -t lucene / elasticsearch backends); rules: /usr/share/blueteam/rules/sigma
- sigma convert -t sqlite RULE.yml   (Sigma -> SQL for logs loaded into SQLite / DuckDB: cloud, Okta, Kubernetes audit JSON)
- trivy rootfs DIR | trivy fs --scanners vuln,secret DIR | trivy image --input IMAGE.tar | trivy sbom ...
  (offline: vulnerability DB baked at build time, see the date in `head -4 /usr/local/bin/trivy`)
- Reference data in /usr/share/blueteam/ref (run `ref-data` for the list and the fetch date of each file):
  cisa-kev.json, epss.csv.gz, attack-enterprise.json (ATT&CK STIX), lolbas.json, loldrivers.json, hijacklibs.json,
  lolrmm.json, gtfobins/, tor-exit-nodes.txt, public_suffix_list.dat, aws-ip-ranges.json, gcp-ip-ranges.json,
  dbip-city-lite.mmdb + dbip-asn-lite.mmdb (Python maxminddb; say "IP Geolocation by DB-IP" when you show results)
- Python: pysigma, stix2, pymisp (parse MISP JSON offline), mitreattack-python, iocextract, ioc-finder,
  tldextract (bundled suffix list), dnspython

## Memory
- vol -f IMAGE windows.pslist ...  (volatility3; Windows needs symbol packs: present only if built with
  BLUETEAM_VOL_SYMBOLS=1, then add -s /usr/share/blueteam/volatility3/symbols)

## Data
- duckdb (CLI: duckdb -csv -c "select ... from read_json_auto('F')"; also the Python module) / polars / pandas, sqlite3,
  mlr (miller), jq, yq, xmlstarlet, rg (ripgrep), dot (graphviz)
- openssl, gpg, john (offline hash audit)
- Reports: pandoc IN.md -o OUT.docx (also html); Python python-docx, openpyxl, matplotlib, networkx
- Stego: steghide, stegseek, outguess
