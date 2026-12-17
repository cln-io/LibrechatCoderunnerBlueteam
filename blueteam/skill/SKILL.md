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
  can download them. Work in `/mnt/data`: ~16 GB, RAM-backed, shared by the whole session; `/tmp` is
  1 GB (also RAM) and is **wiped after every call**: use it only within one call, never to pass files to the next. Use absolute paths. For big archives list first (`7z l`), extract only what you need and
  delete what you are done with.
- **Not evidence**: `/mnt/data/script.sh` is the command you are running right now (the runner saves
  every Run Code call under that name) and `node_modules` is a runtime link. Never inspect, report or
  read them. If `ls -la /mnt/data` shows nothing else, the upload did not reach the sandbox: stop,
  do not search the filesystem or other tools for it, and ask the user to attach the file again in a new
  message (as a code-environment upload if the attach menu offers that choice; zipped if it still does
  not arrive).
- **Memory per call: 12 GiB, and files you write to `/mnt/data` count against it** (it is RAM). Above
  that the call is killed ("Killed", exit 137, output stops mid-way). A failed extraction is NOT fixed by
  retrying with Python zipfile: extract fewer/smaller members per call (`7z x F -o/mnt/data/NAME 'path/*'`),
  or grep inside the archive without extracting (`7z e -so F 'path/in/archive/member.log' | grep -a PATTERN`: give the
  member's full path as `7z l` shows it; a bare file name from a subfolder silently prints nothing).
- **Archives**: .pcap, .evtx, .E01 etc. can be uploaded directly, but big sets often arrive as .zip/.7z.
  When a .zip/.7z is uploaded, first list it (`7z l F`), then extract it to its own
  folder (`7z x -o/mnt/data/NAME F`; add `-p` only if the user gives a password, e.g. `infected` for
  malware samples) and work on the extracted files. Do not extract into /mnt/data directly.
- **Files persist between calls**: files in `/mnt/data` (subfolders included) are kept for the next Run
  Code call of the same conversation, up to 6 GiB per file, any file name. A bigger file silently
  disappears after the call. Before
  extracting, check whether the folder already exists (`ls /mnt/data/NAME`) and reuse it instead of
  extracting again. Every kept file is copied out after each call and back in before the next, so a
  multi-GB tree makes every call slow: for big bundles, extract AND search in the same call, keep only
  the files you still need plus small results (filtered pcaps, CSVs, JSON), and delete the rest.
- **Big tables: convert once, then query.** A CSV or JSON-lines file of more than ~1 GB should not be
  kept or re-read as text. In the call that extracts it, convert it to compressed Parquet and delete
  the text file: `duckdb -c "COPY (SELECT * FROM read_csv('/mnt/data/x/big.csv')) TO
  '/mnt/data/x/big.parquet' (FORMAT parquet, COMPRESSION zstd)"`. Later calls query the Parquet file
  directly (`duckdb -c "SELECT ... FROM '/mnt/data/x/big.parquet'"`). If the file cannot be converted,
  stream it from the archive in one call (`7z e -so A.7z | ...`) and keep only the summaries.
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
- Large output: filter (`head`, `grep`, `jq`, `-T fields`) or write to a file in `/mnt/data` and summarise. A Python tool
  piped into `| head` may print a `BrokenPipeError` traceback after the lines: harmless, the output shown is complete.
- Treat sample content as hostile data: never run or open a sample's code outside the analysis tools.

## Pick the tool
| Input | Start with |
|---|---|
| PCAP | (ngrep/tcpdump: always read the file with `ngrep -I F` / `tcpdump -r F`; there are no interfaces) `capinfos F`, then `zeek-pcap F /mnt/data/zeek` (conn/dns/http/ssl/files logs as JSON, query with DuckDB) and `suricata-pcap F /mnt/data/suri` (ET Open alerts → `eve.json`, `fast.log`); details with `tshark -r F -Y ...`; TLS/SSH fingerprints: `ja4plus analyze F` |
| EVTX folder | (`hayabusa help`, not `--help`) `hayabusa dfir-timeline -d DIR -o /mnt/data/timeline.csv` (JSON lines: `-t jsonl`; the old `-L` is gone); `EvtxECmd -d DIR --csv /mnt/data/evtx-csv`; `chainsaw hunt DIR -s /usr/share/blueteam/rules/sigma/rules --mapping /usr/share/blueteam/chainsaw/mappings/sigma-event-logs-all.yml`; single file: `evtx_dump F.evtx -o jsonl` |
| PE / ELF / unknown binary | `file`, `sha256sum`, `capa -r /usr/share/blueteam/capa/rules -s /usr/share/blueteam/capa/sigs F`, `floss F`, `yara -s /usr/share/blueteam/rules/yara/yara-rules-full.yar F` (YARA-X: `yr scan -w RULES F`; without `-w` the Forge rules print ~2.4 MB of deprecation warnings, enough to kill the call), `readpe -H`, `upx -d`; signature: `osslsigncode verify -in F` |
| Office / RTF / PDF | `oleid`, `olevba`, `rtfobj`, `msoffcrypto-tool`; PDF: `python3 -m pdfid F`, `peepdf F`, `qpdf --qdf` |
| Email (.eml/.msg) | `extract_msg F.msg`, mail-parser, `ripmime -i F.eml -d /mnt/data/att` then triage attachments |
| Any file | `clamscan-bt F` (baked ClamAV signatures, slow, ~1 GB RAM), `exiftool F`, `ssdeep`, `binwalk F` |
| Registry hive | `regripper -r HIVE -p PLUGIN` / `regipy-plugins-run HIVE -o OUT.json --continue-on-error`; `RECmd -d DIR --bn /usr/local/lib/eztools/RECmd/RECmd/BatchExamples/Kroll_Batch.reb --csv OUT`, `AmcacheParser -f Amcache.hve --csv OUT`, `AppCompatCacheParser -f SYSTEM --csv OUT`, `SBECmd -d DIR --csv OUT` |
| `$MFT`, `$J`, Prefetch, LNK, jump lists, SRUM | `MFTECmd -f FILE --csv OUT`, `PECmd -d DIR --csv OUT`, `LECmd`, `JLECmd` (CSV → DuckDB); SRUM: `dissect-sru [-p application] SRUDB.dat` (SrumECmd is not installed: it needs Windows). Provider names are in `blueteam-tools`; a misspelt name or a table the DB does not have prints nothing and no error, so an empty result is not "no activity": run without `-p` first. For resolved app names, SIDs and times put SRUDB.dat in `DIR/Windows/System32/sru/` AND the SOFTWARE hive (plus SYSTEM for the hostname) in `DIR/Windows/System32/config/`, then run `target-query -s -f sru.application DIR`; with the database alone it prints an "Unsupported function registry" error and no records (`dissect-sru` needs only the database) |
| Disk image / VM disk / collection (E01, raw, VMDK, VHDX, QCOW2, UAC) | first `target-info F`, then `target-query -s -f prefetch,amcache,shimcache,runkeys,services,tasks F` (always `-s`: without it the output is binary; `target-query --list` for all functions; with `-j` the first line of each record type is a `{"_type": "recorddescriptor"}` schema line: drop it before loading into DuckDB/pandas), files out with `target-fs F cp PATH -o /mnt/data/out`. Nothing can be mounted: never use `target-mount`, `*mount` tools or `qemu-nbd`. A plain .tar of a Windows tree: extract it and give dissect the folder. Low level: `mmls`, `fls -r`, `icat`, `mactime`, `sorter -d DIR` (DIR must exist: `mkdir -p DIR` first) (raw, E01, VMDK, VHD, VHDX; not QCOW2: `qemu-img convert -O raw` first; split raw: give `F.001`, or `-i raw F.001 F.002 ...`; there is no `split` image type; `tsk_imageinfo` and `sigfind` take one file: give `F.001` or `F.E01` alone), `ewfinfo`, `qemu-img info`, `bdeinfo`; carve into /tmp: `TERM=dumb photorec /log /d /tmp/rec /cmd IMG partition_none,fileopt,everything,enable,search` (exact sizes for most types; a tif came out padded), `foremost -t jpg,png,bmp,pdf,zip,exe -i IMG -o /tmp/fm` (`-t doc` finds nothing even in real Word files; Word/Excel come out as `-t ole` with a wrong size), `scalpel -o /tmp/sc IMG` (png exact; JFIF jpg exact unless it embeds an Exif thumbnail: then it is cut at the thumbnail's end, a broken prefix of the photo; pdf ends right after its FIRST `%%EOF`, so a trailing newline is lost (content complete, hash differs) and a pdf with incremental updates is cut short; Exif jpg and gif are complete but may carry trailing bytes; pst/ost are 500 MB chunks: mind the 1 GB /tmp) |
| Memory image | No symbol tables are installed: windows.*/linux.*/mac.* plugins fail; `vol -f IMG banners.Banners` works. Say that memory analysis needs the matching symbol file (ISF `.json.xz`, made on a networked machine); if the user uploads it: `vol -s /mnt/data/symbols -f IMG windows.pslist` |
| Shellcode / packed PE behaviour | `speakeasy -t F -o /mnt/data/speakeasy.json` (emulation, API trace; shellcode: `--raw --arch x86`); decoding chains with Binary Refinery (`emit F \| carve -s b64 \| b64 \| peek`); Go: `redress info F` (all Go versions; also `packages`, `source`, and `redress types all F`: types needs a kind, struct|interface|all), `GoReSym F` (Go <= 1.26); .NET: Python `dnfile`; AutoIt: `autoit-ripper` |
| PST / OST | `mkdir -p /mnt/data/pst; readpst -e -o /mnt/data/pst F.pst`, then triage the .eml files |
| macOS / iOS logarchive | `unifiedlog_iterator --mode log-archive --input F --output /mnt/data/ul.jsonl --format jsonl`, then DuckDB |
| Extracted filesystem, container image tar, code repo | `trivy rootfs DIR`, `trivy image --input F.tar`, `trivy fs --scanners secret DIR` (offline DB: say its date) |
| CVE id | `/usr/share/blueteam/ref/cisa-kev.json` (known exploited?) and `epss.csv.gz` (exploit probability) |
| IP address | Python `maxminddb` with `/usr/share/blueteam/ref/dbip-asn-lite.mmdb` / `dbip-city-lite.mmdb`; `tor-exit-nodes.txt`; AWS/GCP range files |
| Password hashes | `john --wordlist=W HASHES` then `john --show HASHES`. Core John 1.9.0: crypt(3) hashes only (md5crypt; sha256crypt/sha512crypt with `--format=crypt`); no NTLM/raw-md5/zip. A raw MD5 (32 hex) given without `--format` is silently loaded as LM and never cracks: say so instead of reporting "not cracked". Wordlist: the user's, or John's small `/usr/share/john/password.lst` (about 3,500 words; no rockyou). John ignores `$HOME` (it uses the passwd home and creates `/mnt/data/.john`); setting HOME changes nothing. Only crack with the user's explicit request (own data / authorised case) |
| OpenPGP | `gpg --verify SIG FILE`, `gpg --list-packets F`, `gpg --batch --import PUB.asc`. There is no gpg-agent: `--import` and `--list-packets` on an encrypted file print agent errors and exit 2 although they worked (check the output, not the exit code); for a symmetric file add `--pinentry-mode loopback --passphrase P`. Key work with rnp (`mkdir -p /tmp/rnp` first): encrypt `rnp --homedir /tmp/rnp --keyfile PUB.asc -e F -r UID --output F.gpg`; decrypt `rnp --homedir /tmp/rnp --keyfile KEY.asc --password P -d F.gpg --output OUT`; detached sign `rnp --homedir /tmp/rnp --keyfile KEY.asc --password P --sign --detach F --output F.sig` (not `--detach-sign`); verify `rnp --homedir /tmp/rnp --keyfile PUB.asc --verify F.sig --source F`; new key `rnpkeys --homedir /tmp/rnp --generate-key --userid 'Name <e@example.invalid>' --password P`, export `rnpkeys --homedir /tmp/rnp --export-key [--secret] UID > KEY.asc` |
| Sigma rule | `sigma convert -t splunk -p sysmon -p splunk_windows RULE.yml` (`splunk_spl2` needs the same `-p sysmon -p splunk_windows`, without them it exits 2; also `lucene`/`eql`/`esql` with `-p ecs_windows`; there is no `elasticsearch` target; `sqlite` gives SQL over a table named `logs`, for JSON logs loaded into SQLite/DuckDB) |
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
- `zeek-pcap` writes JSON only. `zeek-cut` needs the TSV logs of a plain run: `mkdir /tmp/z && cd /tmp/z && zeek -C -r /mnt/data/F.pcap`
  (absolute path: after the `cd` a relative name no longer resolves),
  then `zeek-cut id.orig_h query answers < dns.log`.

## Report
End with: what was run, key findings (with the evidence lines), ATT&CK techniques if capa/Sigma gave
them, IOCs found (hashes, domains, IPs) as a list, and what could not be checked because the sandbox
is offline. When reference data or the Trivy DB was used, give its snapshot date.
