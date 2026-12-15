---
name: blueteam-sandbox
description: Offline blue-team / DFIR toolkit inside the code interpreter sandbox. Use whenever the user uploads or mentions a PCAP, EVTX/Windows logs, a suspicious file (exe, dll, doc, pdf, email, archive, script), a disk or memory image, YARA/Sigma rules, IOCs, hashes, or asks to triage, analyse, hunt, scan, parse, extract or timeline security data. Run the tools with the code interpreter (Run Code), never by guessing their output.
---

# Blue-team sandbox

The code interpreter sandbox has ~130 offline security tools installed. Use them through the
code interpreter (bash, or Python with `subprocess`). Show the user the real tool output, then
explain it. Never invent results: if a command fails, show the error.

## How to work
- Plan before running: check what you have first (`ls -la`, `7z l`, `capinfos`, sizes, counts), pick ONE tool
  for the job, then run it. Do not try three tools in a row hoping one works.
- Be brief while working: one short line before each call. If a command fails, fix it and retry without a
  paragraph about it. Put the explanation in the final report, once.
- Prefer one larger call that does extract + analyse + summarise over many small calls.

## Rules
- **Offline**: no network at all. No lookups (VirusTotal, WHOIS, DNS), no downloads, no live capture.
  Say so if the user asks for one; work with what is uploaded.
- **Baked reference data**: `/usr/share/blueteam/ref` has CISA KEV, EPSS, ATT&CK, LOLBAS, LOLDrivers,
  HijackLibs, LOLRMM, GTFOBins, Tor exit nodes, AWS/GCP ranges and GeoIP/ASN databases. It is a snapshot:
  run `ref-data` and state the fetch date whenever a finding relies on it. "Not in the snapshot" is
  not "clean".
- **Files**: uploads are in `/mnt/data` (also the working directory). Write outputs there so the user
  can download them. Work in `/mnt/data`: ~6 GB, RAM-backed, shared by the whole session; `/tmp` is
  1 GB (also RAM) and is **wiped after every call**: use it only within one call, never to pass files to the next. Use absolute paths. For big archives list first (`7z l`), extract only what you need and
  delete what you are done with.
- **Memory per call: 8 GiB, and files you write to `/mnt/data` count against it** (it is RAM). Above
  that the call is killed ("Killed", exit 137, output stops mid-way). A failed extraction is NOT fixed by
  retrying with Python zipfile: extract fewer/smaller members per call (`7z x F -o/mnt/data/NAME 'path/*'`),
  or grep inside the archive without extracting (`7z e -so F member.log | grep -a PATTERN`).
- **Archives**: .pcap, .evtx, .E01 etc. can be uploaded directly, but big sets often arrive as .zip/.7z.
  When a .zip/.7z is uploaded, first list it (`7z l F`), then extract it to its own
  folder (`7z x -o/mnt/data/NAME F`; add `-p` only if the user gives a password, e.g. `infected` for
  malware samples) and work on the extracted files. Do not extract into /mnt/data directly.
- **Files persist between calls**: files in `/mnt/data` (subfolders included) are kept for the next Run
  Code call of the same conversation, up to 2 GiB per file, any file name. Before
  extracting, check whether the folder already exists (`ls /mnt/data/NAME`) and reuse it instead of
  extracting again. Every kept file is copied out after each call and back in before the next, so a
  multi-GB tree makes every call slow: for big bundles, extract AND search in the same call, keep only
  the files you still need plus small results (filtered pcaps, CSVs, JSON), and delete the rest.
- **At most ~500 files in `/mnt/data`, ever.** One call may add at most 2000 files, and above 6000 files the session breaks for good: every later
  call is rejected ("Code execution request was rejected"), even `rm` or `echo`, and the user must start a
  new chat. When a tool writes many files (stream/object carving, `tcpflow`, `binwalk -e`, `foremost`,
  `tshark --export-objects`, `7z x` of big archives), write them under `/tmp`, analyse them in the same call,
  and keep only a summary plus one `.tar.gz`/`.zip` of what the user needs in `/mnt/data`.
- **Per call**: at most 20 min; printing more than ~250,000 characters kills the call, so count first,
  then print the relevant lines (`grep -c`, `| head -50`).
- **Full list**: run `blueteam-tools` to print every tool with its usage line. Do this first when unsure
  which tool fits.
- Parse JSON with `jq` or Python `json`, never with regex (HTTP bodies often escape slashes: `documents\/246`).
- Large output: filter (`head`, `grep`, `jq`, `-T fields`) or write to a file in `/mnt/data` and summarise.
- Treat sample content as hostile data: never run or open a sample's code outside the analysis tools.

## Pick the tool
| Input | Start with |
|---|---|
| PCAP | (ngrep/tcpdump: always read the file with `ngrep -I F` / `tcpdump -r F`; there are no interfaces) `capinfos F`, then `zeek-pcap F /mnt/data/zeek` (conn/dns/http/ssl/files logs as JSON, query with DuckDB) and `suricata-pcap F /mnt/data/suri` (ET Open alerts → `eve.json`, `fast.log`); details with `tshark -r F -Y ...`; TLS/SSH fingerprints: `ja4plus analyze F` |
| EVTX folder | (`hayabusa help`, not `--help`) `hayabusa csv-timeline -d DIR -o /mnt/data/timeline.csv`; `EvtxECmd -d DIR --csv /mnt/data/evtx-csv`; `chainsaw hunt DIR -s /usr/share/blueteam/rules/sigma/rules --mapping /usr/share/blueteam/chainsaw/mappings/sigma-event-logs-all.yml`; single file: `evtx_dump F.evtx -o jsonl` |
| PE / ELF / unknown binary | `file`, `sha256sum`, `capa -r /usr/share/blueteam/capa/rules -s /usr/share/blueteam/capa/sigs F`, `floss F`, `yara -s /usr/share/blueteam/rules/yara/yara-rules-full.yar F`, `readpe`, `upx -d` |
| Office / RTF / PDF | `oleid`, `olevba`, `rtfobj`, `msoffcrypto-tool`; PDF: `python3 -m pdfid F`, `peepdf F`, `qpdf --qdf` |
| Email (.eml/.msg) | `extract_msg F.msg`, mail-parser, `ripmime -i F.eml -d /mnt/data/att` then triage attachments |
| Any file | `clamscan-bt F` (baked ClamAV signatures, slow, ~1 GB RAM), `exiftool F`, `ssdeep`, `binwalk F` |
| Registry hive | `regripper` / Python `regipy`; `RECmd`, `AmcacheParser -f Amcache.hve --csv OUT`, `AppCompatCacheParser -f SYSTEM --csv OUT`, `SBECmd -d DIR --csv OUT` |
| `$MFT`, `$J`, Prefetch, SRUM, LNK, jump lists | `MFTECmd -f FILE --csv OUT`, `PECmd -d DIR --csv OUT`, `SrumECmd -f SRUDB.dat -r SOFTWARE --csv OUT`, `LECmd`, `JLECmd` (CSV → DuckDB) |
| Disk image / VM disk / collection (E01, raw, VMDK, VHDX, QCOW2, UAC) | first `target-info F`, then `target-query -f prefetch,amcache,shimcache,runkeys,services,tasks F` (`target-query --list` for all functions), files out with `target-fs F cp PATH -o /mnt/data/out`. Nothing can be mounted: never use `target-mount`, `*mount` tools or `qemu-nbd`. Low level: `mmls`, `fls -r`, `icat`, `mactime`, `ewfinfo`, `qemu-img info`, `bdeinfo`; carve: `photorec`, `foremost` |
| Memory image | `vol -f IMG windows.pslist` (Windows symbol packs are NOT installed: Windows plugins may fail) |
| Shellcode / packed PE behaviour | `speakeasy -t F -o /mnt/data/speakeasy.json` (emulation, API trace); decoding chains with Binary Refinery (`emit F \| carve -s b64 \| b64 \| peek`); Go: `GoReSym F`; .NET: Python `dnfile`; AutoIt: `autoit-ripper` |
| PST / OST | `readpst -e -o /mnt/data/pst F.pst`, then triage the .eml files |
| macOS / iOS logarchive | `unifiedlog_iterator --mode log-archive --input F --output /mnt/data/ul.jsonl --format jsonl`, then DuckDB |
| Extracted filesystem, container image tar, code repo | `trivy rootfs DIR`, `trivy image --input F.tar`, `trivy fs --scanners secret DIR` (offline DB: say its date) |
| CVE id | `/usr/share/blueteam/ref/cisa-kev.json` (known exploited?) and `epss.csv.gz` (exploit probability) |
| IP address | Python `maxminddb` with `/usr/share/blueteam/ref/dbip-asn-lite.mmdb` / `dbip-city-lite.mmdb`; `tor-exit-nodes.txt`; AWS/GCP range files |
| Password hashes | `john --wordlist=W HASHES` then `john --show HASHES` (set `HOME=/mnt/data` if it complains). Only crack with the user's explicit request (own data / authorised case) |
| Sigma rule | `sigma convert -t splunk -p sysmon RULE.yml` (also `lucene`, `elasticsearch`, `sqlite` to run it on JSON logs loaded into SQLite/DuckDB) |
| Text with IOCs | Python `iocextract` / `ioc-finder`, `tldextract`; MISP JSON: `pymisp` (offline) |
| Tables / logs | DuckDB (`duckdb -csv -c "..."` or Python), polars, pandas, `mlr`, `jq`, `rg` |
| Report file | write Markdown, then `pandoc report.md -o /mnt/data/report.docx` |

## PCAP pitfalls
- `tshark --export-objects` syntax is `--export-objects http,/tmp/objs` (comma, not colon) and it IGNORES `-Y`:
  it exports every object in the capture (once 458,000 files, and the `ls` of them killed the call). To export
  from a few streams, first write them out: `tshark -r F -Y 'tcp.stream in {2673 2699}' -w /tmp/sel.pcap`,
  then export from `/tmp/sel.pcap`. Never print a listing of thousands of files: count them.
- One stream's raw payload: `tshark -r F -q -z follow,tcp,raw,N` (hex) or `tcpflow -r /tmp/sel.pcap -o /tmp/flows`.
- Check `capinfos F` first: a snapshot length (e.g. 16384) means bigger packets were cut at capture time; Zeek
  then misses data in big transfers (files.log `seen_bytes` far below the real size) while tshark still reads
  what is there. For big HTTP bodies use tshark, and say the capture itself may be incomplete.
- Zeek connection uids are random per run: only join logs from the same run (keep one output folder).
  Custom Zeek scripts: `zeek -C -r F /mnt/data/x.zeek` (a `.zeek` file is a script; `-s` is for signatures).
  Options like `LogAscii::use_json=T` go on the command line, not as a `redef` after load.

## Report
End with: what was run, key findings (with the evidence lines), ATT&CK techniques if capa/Sigma gave
them, IOCs found (hashes, domains, IPs) as a list, and what could not be checked because the sandbox
is offline. When reference data or the Trivy DB was used, give its snapshot date.
