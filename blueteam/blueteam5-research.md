# Offline DFIR Sandbox: What to Add in the Next Image (December 2026)

Tool evaluation written before the blueteam5 build. Not every recommendation was adopted: `TOOLS.md` lists what the image actually contains. "You" below is the operator of an offline, jailed analysis sandbox.

The most valuable addition is Fox-IT's **dissect** framework (AGPL-3.0, pure Python, still under active development in 2026). It reads disk images, virtual disks, BitLocker/LUKS, APFS/XFS/btrfs/VMFS, UAC collections and even Fortinet and NetScaler appliance images without FUSE or loop devices, so it fills your biggest gap: you have artefact parsers but no unprivileged whole-image layer. After it come Zeek 9.0 LTS run as a one-shot `zeek -r` converter, Eric Zimmerman's tools on .NET 10, a Sigma-to-SQLite path for cloud logs, and an offline vulnerability/SBOM scanner with its database baked in at build time.

## TL;DR
- **Add these first:** dissect, Zeek 9.0 (plus JA4 tooling), EZ Tools on .NET 10, pySigma-backend-sqlite with Zircolite for the SigmaHQ cloud rules, and Trivy (or Grype+Syft) with a pre-downloaded DB. Together they cover images, network, Windows, cloud and supply chain with no servers, no FUSE and no runtime network access.
- **The main offline traps:** Volatility 3 symbols (`--remote-isf-url` and PDB download go online), Trivy/Grype/osv-scanner DB auto-update, AppImage builds of iLEAPP/ALEAPP/DIE (they need FUSE; run from source or extract them), the Chromium-based renderers kaleido v1 and mermaid-cli, and TruffleHog verification.
- **Rejected:** RITA (needs ClickHouse), Malcolm/Arkime/Timesketch/SOF-ELK/IRIS/TheHive (servers), Zui/NetworkMiner/Autopsy (GUI), MemProcFS/xmount/dislocker/apfs-fuse mount modes (FUSE), MVT (consent-restricted licence), Malpedia (non-commercial), MaxMind GeoLite (account-gated EULA). JA4+ beyond plain JA4 is fine for an internal SOC but needs an OEM licence if you monetise it.

**Legend:** **[V: x]** means verified this cycle from the project's own repo, docs, release page or an equivalent primary source x. **[I]** means my inference or prior knowledge that I did not re-verify this cycle; check it at build time. Installed sizes are always [I] unless stated otherwise.

## Key Findings
- **dissect is the backbone you are missing.** The `dissect` meta-package pins sub-packages including dissect.apfs, btrfs, cim (WMI), clfs, etl, evidence, extfs, fve, hypervisor, ntfs, regf, shellitem, vmfs, volume and xfs, and its licence is "AGPL-3.0-or-later" [V: fox-it/dissect pyproject.toml]. dissect.fve "implement[s] parsers for … Bitlocker … and Linux Unified Key Setup (LUKS1 and LUKS2)" [V: fox-it GitHub org]. dissect.target is still shipping dev builds (3.25.2.dev99 on 18 Nov 2026, with release history running to 30 Nov 2026) on top of the latest stable 3.25.1 (25 Feb 2026) [V: pypi.org/project/dissect.target]. Its loaders include UAC collections, NetScaler techsupport bundles, AD1 and VBK [V: dissect.target releases]. AGPL only creates obligations if you distribute dissect or expose a modified version over a network; internal unmodified use in a sandbox is fine [I].
- **Zeek is current and LTS.** Zeek 9.0.0 was released on 14 September 2026, and "the Zeek 9.0.x series will see security fixes and relevant backports for a bit over a year" [V: zeek.org]. The bugfix/security release 9.0.1 followed on 26 October 2026 and fixes several HIGH advisories, e.g. GHSA-rmv9-rq35-fw28 (SSL) [V: zeek/zeek GitHub release v9.0.1; Zeek community announcement].
- **EZ Tools now target .NET 10.** The current CLI tools "are built for both .net 4.7.2 and .net 10, except AmcacheParser, SQLECmd, VSCMount and WxTCmd, which are .net 10 only", and MFTECmd is at 2026.11.1 [V: ericzimmerman.github.io]. Older Linux guides pin .NET 9; follow the site and install the .NET 10 runtime.
- **Sigma can run on cloud JSON offline.** `pySigma-backend-sqlite` v2.1.1 (18 Oct 2026, LGPL-3.0, SigmaHQ org) "Converts Sigma rules into SQLite queries" and has a `zircolite` output format [V: PyPI/GitHub]. I found no maintained DuckDB backend; the only one is "A WIP DuckDB backend" [V]. The cerez23 Sigma Rule Library, synced from SigmaHQ/sigma commit 06c6890 on 2026-12-08, lists 131 Azure, 59 AWS, 26 GCP and 24 Okta rules out of 3,806. A pySigma-backend-google-secops issue (#112) counts 19 M365 and 16 Kubernetes rules. Both are third-party counts, not official SigmaHQ figures [V: cerez23; pySigma-backend-google-secops #112].
- **The JA4 licence split matters.** "JA4: TLS Client Fingerprinting is open-source, BSD 3-Clause", while JA4S/JA4H/JA4X/JA4SSH/JA4T etc. are "licensed under the FoxIO License 1.1 … permissive … for academic and internal business purposes, but is not permissive for monetization" [V: FoxIO-LLC/ja4 README]. FoxIO's FAQ adds that indirectly providing value to paying customers also needs an OEM licence [V: License FAQ.md]. An in-house SOC is fine. An MSSP or a contractor billing for IR should get legal sign-off.

---

## 1. Network

| Tool | Purpose / what it adds | Install · size · runtime | Release · maintenance | Licence | Offline / unprivileged notes |
|---|---|---|---|---|---|
| **Zeek 9.0 LTS** (`zeek -r file.pcap`) | Turns a PCAP into structured conn/dns/http/ssl/ssh/files/x509/kerberos logs (JSON with `LogAscii::use_json=T`). Adds protocol-level logs that Suricata EVE and tshark don't give in one pass, and file extraction via the Files framework. | Official binary packages or build · ~150–250 MB [I] · C++ | 9.0.0 on 14 Sep 2026; 9.0.1 on 26 Oct 2026; LTS for "a bit over a year" [V: zeek.org] | BSD-3 [I] | One-shot mode needs no cluster, zeekctl or broker [I]. Pre-install `zkg` packages (JA4, HASSH) at build time, because zkg fetches from GitHub [I]. Kerberos.log now also logs AP-REQ [V: zeek community]. |
| **FoxIO ja4** (Python script / Zeek package) and **ja4plus** (PyPI) | JA4/JA4S/JA4H/JA4X/JA4SSH/JA4T fingerprints from PCAPs. You have no JA3/JA4 tooling today. | pip / zkg · <5 MB [I] · Python | ja4plus is an independent BSD-3 library [V: PyPI ja4plus] | JA4 is BSD-3; JA4+ is FoxIO 1.1 [V: FoxIO repo] | Fully offline. Licence caveat above. |
| **HASSH** (Zeek script or Python) | SSH client/server fingerprints | zkg/pip · tiny [I] | Upstream salesforce/hassh appears dormant [I] | BSD-3 [I] | Offline. Check whether your Zeek build already logs it before adding [I]. |
| **Beacon detection: DuckDB over Zeek conn.log** (own script) | Interval/jitter/data-size scoring in the RITA style, with no ClickHouse | none (you have DuckDB/polars) | n/a | n/a | Recommended instead of RITA (rejected, see below) [I]. |
| **nfstream** | Python flow features + nDPI application labels from PCAPs. Adds DPI labels to flows; Zeek doesn't do app-ID the same way. | pip · ~50 MB [I] · C + Python | Check release cadence at build [I] | LGPL-3.0 [I] | Offline; reads files, no capabilities needed [I]. Lower priority. |
| **NetFlow/IPFIX** | nfdump already covers nfcapd. For IPFIX in PCAPs, tshark/Zeek decode it. No gap worth new space [I]. | — | — | — | — |
| **Credential extraction: PCredz / credslayer** | Cleartext creds and NTLM/Kerberos hashes from PCAPs | pip/git · small · Python | PCredz is maintained sporadically; credslayer looks dormant [I] | GPL-3 [I] | Offline. Zeek's ntlm/kerberos/http logs plus impacket cover most of this; PCredz is optional [I]. |

## 2. Windows artefacts

| Tool | Purpose / what it adds | Install · size · runtime | Release · maintenance | Licence | Offline / unprivileged notes |
|---|---|---|---|---|---|
| **EZ Tools (MFTECmd, PECmd, AmcacheParser, AppCompatCacheParser, SrumECmd, SBECmd, JLECmd, LECmd, RECmd+Batch, RBCmd, WxTCmd, SQLECmd, bstrings, SumECmd)** | The de-facto reference CSV output for $MFT/$J/$LogFile/$I30, Prefetch, Amcache, Shimcache, SRUM, shellbags, jump lists, Recycle Bin, Windows Timeline, SUM (UAL). Adds $J/$LogFile, SRUM, jump lists, shellbags and SUM, which you lack in parsed form. | Zip download at build + .NET 10 runtime · tools ~150 MB + runtime ~70–100 MB [I] | MFTECmd 2026.11.1; .NET 10 builds [V: ericzimmerman.github.io] | MIT for most repos [I] | Offline once downloaded. Run as `dotnet X.dll`. Set `DOTNET_CLI_TELEMETRY_OPTOUT=1` and `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` if ICU is absent [I]. RECmd/SQLECmd maps and batch files must be bundled [I]. |
| **dissect.target plugins** | The same artefact families (prefetch, amcache, shimcache, shellbags, jumplists, SRUM, BAM, services, tasks, Defender, browser), **read straight from E01/VMDK/VHDX** without mounting, with records out to JSON/CSV | pip `dissect` · ~150–250 MB with deps [I] · Python | dissect.target dev builds through 3.25.2.dev99 (18 Nov 2026); stable 3.25.1 (25 Feb 2026) [V: pypi.org/project/dissect.target] | AGPL-3.0 [V] | No FUSE needed for `target-query`/`target-fs`/`target-shell`. Only `target-mount` uses FUSE, so don't use it [I]. |
| **WMI repository: dissect.cim** (or flare-wmi/python-cim) | Parses OBJECTS.DATA, including persistence via EventConsumers | in dissect [V: pyproject] | — | AGPL-3.0 | flare-wmi is stale; prefer dissect.cim [I]. |
| **ETL: dissect.etl** | Parses ETW .etl files offline | in dissect [V: pyproject] | — | AGPL-3.0 | — |
| **CLFS: dissect.clfs** | Common Log File System (used by registry/TxF logs) | in dissect [V] | — | AGPL-3.0 | — |
| **BitsParser** (FireEye) | qmgr.db / qmgr*.dat BITS jobs | git · small · Python | Dormant [I] | Apache-2.0 [I] | Offline. Add only if dissect's coverage is insufficient [I]. |
| **Defender MPLog / quarantine** | dissect.target has a Defender plugin, including quarantine recovery [I]; otherwise use `rg` on MPLog | — | — | — | Avoid Windows-only DeXRAY builds [I]. |
| **NTDS.dit** | impacket `secretsdump.py -ntds ntds.dit -system SYSTEM LOCAL` already does this offline. Add **ntdissector** (Synacktiv) only if you need full object/ACL/timeline export [I]. | pip · small | Check [I] | GPL-3 [I] | Offline. |
| **Volume Shadow Copies** | dissect reads VSS natively. libvshadow `vshadowinfo`/pyvshadow also works without the mount tool [I]. | — | — | — | Never use `vshadowmount` (FUSE). |

Sysmon/EVTX: Hayabusa, Chainsaw and evtx_dump already cover this. Adding EvtxECmd only matters for its Maps (normalised columns); skip it unless analysts want that CSV schema [I].

## 3. Linux and macOS artefacts

| Tool | Purpose / what it adds | Install · size · runtime | Release · maintenance | Licence | Offline / unprivileged notes |
|---|---|---|---|---|---|
| **unifiedlog_iterator** (mandiant/macos-UnifiedLogs) | Parses a .logarchive or extracted tracev3/uuidtext/dsc into JSONL/CSV on Linux. **This is the only practical Linux parser for unified logs.** | Static binary; x86_64-linux release tarball ~1.4 MB [V: release assets] · Rust | v0.7.0, 12 Sep 2026; also adopted by iLEAPP [V: GitHub releases, iLEAPP PR #2184] | Apache-2.0 [V: kairon-dfir PR citing upstream] | Offline. Output is very large, so stream it into DuckDB. Without timesync context, timestamps stay unresolved in single-file mode [V: RUNNING.md]. |
| **dissect.target (Linux/macOS)** | journald, auth/syslog, bash/zsh history, cron, systemd units, users, SSH keys, plus the **UAC collection loader** [V: releases "Add loader for Unix-like Artifacts Collector"] | — | — | AGPL-3.0 | Reads journal files without systemd [I]. |
| **journalctl --file / -D** | Native journald reading of copied files | apt systemd (client only) · ~10 MB [I] | — | LGPL-2.1 [I] | Works on copied files without a running systemd [I]. dissect is the lighter alternative. |
| **ausearch/aureport `-if`** | Interprets offline audit.log (uid/syscall names, `-i`) | apt `auditd` (use only the CLI) · ~2 MB [I] | — | GPL-2 [I] | Don't start auditd. laurel is a live-pipeline plugin and adds nothing offline [I]. |
| **mac_apt** | macOS image/artefact framework (FSEvents, plists, quarantine, KnowledgeC, etc.) | git + pip · ~100 MB [I] · Python | Maintenance slowing [I] | MIT [I] | Its image path uses pytsk/pyaff4; don't use mount options [I]. |
| **ccl_bplist / plistlib** | NSKeyedArchiver-aware plist decoding (Python's plistlib can't deserialise NSKeyedArchiver) | pip · tiny | [I] | MIT [I] | — |
| **FSEventsParser** (dlcowen) | FSEvents records to SQLite/TSV | git · tiny · Python | Dormant [I] | Apache-2.0 [I] | Use mac_apt's built-in FSEvents module instead if you install mac_apt [I]. |
| **APOLLO** | KnowledgeC/pattern-of-life SQL modules (macOS/iOS) | git · small · Python | Dormant [I] | GPL-3 [I] | Largely superseded by iLEAPP modules [I]. |

## 4. Whole-image, timeline, virtual disks, encryption, filesystems

| Tool | Purpose / what it adds | Install · size · runtime | Release · maintenance | Licence | Offline / unprivileged notes |
|---|---|---|---|---|---|
| **dissect (dissect.hypervisor, .volume, .fve, .apfs, .xfs, .btrfs, .vmfs, .extfs, .ntfs, .squashfs)** | VMDK/VHD(X)/QCOW2 [I for exact formats], LVM/MBR/GPT, **BitLocker + LUKS1/2 with a known key/passphrase** [V: fox-it org], APFS/XFS/btrfs/VMFS [V: pyproject] | pip | Active 2025–2026 [V] | AGPL-3.0 | No FUSE/loop. This is the single answer to most of section 4. |
| **Plaso (log2timeline/psort/psteal)** | Super-timeline across 100+ parsers into a .plaso store, then `psort` to CSV/JSONL. Adds one consolidated timeline. | pip or GIFT PPA · ~300–500 MB with libyal deps [I] · Python | Stable 20260720; pre-releases 20260928, 20261025, 20261027 [V: GitHub releases] | Apache-2.0 [I] | Server-free when you output to file (the OpenSearch output is optional). On large images the 20-minute call limit needs parser filters (`--parsers`) or per-artefact runs, since log2timeline is not resumable across calls [I]. |
| **libyal Python bindings** (pyfvde, pyfsapfs, pybde, pyluksde, pyvmdk, pyvhdi, pyqcow, pyvshadow, pyfsntfs, pyfsxfs, pyfsext, pyfsrefs) | Library-mode access with no FUSE. **FileVault 2 (CoreStorage) via libfvde** and APFS-encrypted volumes via libfsapfs fill gaps dissect may not cover [I]. | pip/PPA (Plaso pulls many in) · small each | Most are labelled alpha/experimental [I] | LGPL-3.0 [I] | Use the `py*` bindings or `*info`/`*export` tools only. Never the `*mount` tools (FUSE). |
| **ReFS** | libfsrefs is experimental [I]. I could not verify a mature open-source ReFS parser this cycle, so treat ReFS as a known gap. | — | — | — | — |

## 5. Malware triage

| Tool | Purpose / what it adds | Install · size · runtime | Release · maintenance | Licence | Offline / unprivileged notes |
|---|---|---|---|---|---|
| **Detect It Easy (`diec`)** | Packer/compiler/protector/installer ID with a large signature DB. Much broader than pev/capa for packers and installers (NSIS, Inno, AutoIt, Nuitka, PyInstaller, .NET obfuscators) [I]. | .deb or build; AppImage 45.9 MB [V: DIE-engine releases] · C++/Qt | **4.0.0 released 4 Nov 2026**; signature DB updated 10 Dec 2026 [V: GitHub releases] | MIT, "Copyright (c) 2012-2026 hors" [V: horsicq/Detect-It-Easy LICENSE] | `diec` still links Qt core libs [I]; a Qt5/Qt6 mismatch has bitten packagers [V: SAUR PR]. **Don't use the AppImage (FUSE)**; use the .deb or `--appimage-extract` at build. Pin the `db` folder. |
| **GoReSym** | Go symbol, type and string recovery, including stripped/UPX-damaged binaries | Static Go binary · ~10 MB [I] | **v3.4.1, 14 Sep 2026**; supports Go 1.20–1.26 layouts [V: GitHub releases] | MIT [V: Mandiant org listing] | Fully offline. |
| **speakeasy** | Windows user/kernel **emulation** of PE and shellcode with API tracing. This is your shellcode-emulation gap. | pip `speakeasy-emulator` · ~60 MB incl. unicorn [I] · Python | **v2.0.0 on 17 Nov 2026**, "first stable release since 1.5.11 (June 2022)", Python ≥3.10, Unicorn ≥2.1.4 [V: release notes] | MIT [I] | Emulation, not execution, so it passes. Uses ptrace-free Unicorn [I]. |
| **Binary Refinery (binref)** | Composable CLI units for decoding, decompression, XOR, PE/.NET/office carving and script deobfuscation. Covers the CyberChef/chepy use case in a pipeline an LLM can drive. | pip · ~100 MB with extras [I] · Python | Very active [I] | BSD-3 [I] | Offline. Some optional extras pull large deps [I]. |
| **dnfile + dncil**; **ilspycmd** | .NET metadata/IL parsing (Python), plus full C# decompilation (ilspycmd) | pip; `dotnet tool` at build · small; ilspycmd ~50 MB [I] | [I] | MIT [I] | ilspycmd reuses the .NET runtime you add for EZ Tools, so it is cheap. Install it as a tool-path package at build, since `dotnet tool install` fetches from NuGet [I]. |
| **pyinstxtractor-ng + pycdc** | PyInstaller unpacking, then .pyc decompilation | pip/git; build pycdc · small · Python/C++ | [I] | GPL-3 / GPL-3 [I] | PyLingual is an online service, so reject it [I]. |
| **Nuitka** | No reliable decompiler exists. Use DIE for detection, plus strings/FLOSS and binref for embedded payloads [I]. | — | — | — | — |
| **AutoIt-Ripper** | Extracts AutoIt3 scripts from compiled EXEs | pip · small | [I] | MIT [I] | Offline. |
| **7-Zip `7zz`** (official Linux static) | Unpacks NSIS, MSI, CAB, ISO/UDF, VHD(X), WIM, CHM and RAR5 | Static binary · ~3 MB [I] | [I] | LGPL-2.1 + unRAR restriction [I] | The unRAR clause bans building a RAR *compressor*; extraction is fine [I]. |
| **msitools** (`msiinfo`, `msidump`) | MSI tables (CustomAction!) | apt · ~2 MB [I] | — | LGPL-2.1 [I] | — |
| **Didier Stevens Suite** (oledump, onedump, zipdump, rtfdump, base64dump, xorsearch, pdf-parser) | OneNote embedded files, plus quick, scriptable triage the LLM can chain | git · ~10 MB · Python | Active [I] | Public domain / "free" [I], confirm per file | Offline. |
| **XLMMacroDeobfuscator** | Emulates Excel 4.0 macros | pip · small | Dormant [I] | Apache-2.0 [I] | Offline. Still useful for old XLM maldocs. |
| **box-js** | Emulated JScript/WSH execution with IOC output | npm · ~100 MB with Node [I] | [I] | MIT [I] | Needs a Node runtime. It runs JS inside a sandboxed VM, so treat it as emulation [I]. Optional. |
| **PowerShell deobfuscation** | PSDecode/Invoke-Deobfuscation need `pwsh` (.NET). Since you add .NET anyway, `pwsh` costs ~70 MB more [I]. Prefer binref/regex first. | — | — | MIT (pwsh) [I] | pwsh executes script blocks during deobfuscation, so restrict it to AST-based tools only [I]. |
| **Config extractors: MWCP + malduck (CERT.pl)** | Family config extraction frameworks | pip · small | [I] | MIT / BSD-3 [I] | CAPE's parsers are GPL and drag in the CAPE codebase; cherry-pick only [I]. |

## 6. Memory (beyond Volatility 3)

| Item | Purpose / what it adds | Install · size | Status | Licence | Offline notes |
|---|---|---|---|---|---|
| **Abyss-W4tcher/volatility3-symbols** | Pre-built Linux and macOS ISFs indexed by kernel banner | Download selected `.json.xz` into `volatility3/symbols/linux/` at build; each ~2–3 MB compressed [V: release assets, e.g. Debian 7.3.6 = 2.44 MB] | New ISF releases on 10 Dec 2026 [V] | Not verified [I] | **`--remote-isf-url` is a network fetch** [V: README], so bake in a curated subset (e.g. the RHEL/Ubuntu/Debian kernels in your estate) plus `banners_plain.json` for lookup. |
| **Volatility 3 Windows symbol packs** | Offline Windows ISFs | Download at build [I] | — | — | Vol3 otherwise downloads PDBs from Microsoft at runtime [I]. Unknown builds will fail offline. Keep `pdbconv` and a PDB cache of your gold-image builds [I]. |
| **dwarf2json** | Generate ISFs from vmlinux/System.map for custom kernels | Go binary · ~10 MB [I] | [I] | VSL [I] | Needs the debug kernel at build time. |
| **MemProcFS Python API** (`memprocfs` pip, no mount) | Fast process/handle/network/forensic-mode CSVs | pip · ~30 MB [I] | [I] | AGPL-3.0 [I] | FUSE is only for mounting. Symbol download also needs network, so use it only for builds you can pre-cache. Low priority [I]. |

## 7. Cloud and identity logs

| Tool | Purpose / what it adds | Install · size · runtime | Release | Licence | Offline notes |
|---|---|---|---|---|---|
| **pySigma-backend-sqlite** | Sigma to SQLite SQL; run your existing SigmaHQ cloud rules against flattened CloudTrail/Entra/M365/GCP/Okta/K8s JSON | pip · <1 MB | v2.1.1, 18 Oct 2026; needs pySigma ≥2.0.1; "sigma-cli 3.1 still requires pySigma 1.x", so pip falls back to backend 2.0.0 [V: PyPI via subagent] | LGPL-3.0 [V: SigmaHQ org listing; LICENSE file not opened] | No built-in REGEXP: register a Python function. `|cidr` becomes LIKE prefixes [V]. Pin pySigma 2.x and install pipelines with `--no-deps` [V]. |
| **Zircolite** | Applies Sigma (via the SQLite backend) to EVTX/JSON/auditd/Sysmon-for-Linux in an in-memory SQLite | pip/git · ~50 MB [I] | Same maintainer (wagga40) [V] | LGPL-3.0 [I] | Ship pre-converted rulesets, because its rule update fetches online [I]. |
| **DuckDB for cloud logs** | `read_json_auto` over CloudTrail `Records[]`, M365 UAL `AuditData`, Entra sign-ins, K8s audit | already installed | — | — | The DuckDB Sigma backend is WIP/unmaintained [V], so translate SQLite SQL (ILIKE, `regexp_matches`) or use SQLite directly. |
| **Elastic detection-rules** (reference) | Rich cloud/identity detection logic (EQL/KQL) to port | git · ~50 MB [I] | Active [I] | ELv2. Internal use permitted; the only ban is offering it "as a hosted or managed service" [V: LICENSE.txt, ELv2 FAQ] | Not directly executable. Use it as a corpus the LLM can consult. Not OSI open source. |
| **Splunk security_content** (reference) | SPL detections and analytic stories | git · ~200 MB [I] | Active [I] | Apache-2.0 [I] | Reference only. |
| **Microsoft-Analyzer-Suite** (Invictus-IR) | Analyses exported M365/Entra logs | git · needs `pwsh` | [I] | GPL-3 [I] | Analysis-only, but the PowerShell modules may try online lookups (IPinfo) [I]. Optional. |

**Coverage verdict:** SigmaHQ's cloud folder plus the `application/kubernetes/audit` rules already give a usable baseline. The missing piece is an *execution* path, which the SQLite backend provides. Collectors (Microsoft-Extractor-Suite, Untitled Goose Tool, Hawk) need live tenant access, so they fail the no-network constraint.

## 8. Mobile

| Tool | Purpose | Install · runtime | Release | Licence | Notes |
|---|---|---|---|---|---|
| **iLEAPP** | iOS full-file-system/backup/sysdiagnose artefacts to HTML/TSV/KML/timeline | git + pip (source) · ~150 MB [I] · Python | v2026.4.6, 3 Nov 2026 [V: releases] | MIT [V: leapps.org] | Now one program: no args opens the GUI, args give the CLI [V]. **Run it from source**: the Linux release is an AppImage (needs FUSE). |
| **ALEAPP** | Android equivalent | same | v2026.5.0, 27 Nov 2026 [V] | MIT [V] | Same AppImage caveat. Some Signal/WhatsApp modules need a user-supplied key [V: repo]. |
| **EC-DIGIT-CSIRC sysdiagnose (SAF)** | Converts sysdiagnose archives to structured data | git + pip · Python | [I] | EUPL-1.2 [I] | "On linux it expects the Mandiant developed UnifiedLogs tool to be present in the path" [V: README], so it pairs with unifiedlog_iterator. |
| **iphone_backup_decrypt** | Decrypts encrypted iTunes/Finder backups with a known password | pip · tiny | [I] | MIT [I] | Offline. CPU-heavy PBKDF2 but well within limits [I]. |
| **androguard / APKiD** | APK parsing; packer/obfuscator/compiler ID for DEX | pip · ~50 MB [I] | [I] | Apache-2.0 / GPL-3 [I] | Offline. APKiD needs its custom yara-python-dex build [I]. |
| **MVT** | Spyware IOC checks | — | Latest PyPI 2026.10.12 [V: PyPI] | **MVT License 1.1**: "Consensual Use Restriction" [V: docs.mvt.re] | **Flag.** Not OSI open source by its own admission [V]. Corporate ownership doesn't replace user consent [V: secondary]. Also, `download-iocs` is online. Add only with documented consent workflows. |

## 9. Network appliance forensics

| Tool | Purpose | Status | Licence | Notes |
|---|---|---|---|---|
| **dissect.target FortiOS plugin + Fortinet firmware container** | Reads FortiGate images/firmware, users and config; decrypts rootfs.gz, including key carving for v7.6.5+/v8.0.0 [V: dissect.target PRs #652, #1934] | Active [V] | AGPL-3.0 | Works on images/VMDKs you already have. No device access needed. |
| **dissect NetScaler support + fox-it/citrix-netscaler-triage (`iocitrix.py`)** | IOC triage of NetScaler disk images; techsupport-bundle loader [V: releases "Add loader for Netscaler techsupport collector files"] | [V] | AGPL-3.0 [I] | "meant to run on forensic disk images … not on the device itself" [V: README]. Ideal for your model. |
| **q-qp-p/edge-dfir-toolkit** | Sigma + YARA per platform (PAN-OS, FortiOS, Ivanti ICS, NetScaler, ASA/FTD, IOS XE, F5, SonicWall) and an analyzer | Exists [V: repo] | Not verified [I] | Unknown maturity. Vet the rules before shipping. Its own note says "ICT is one signal, never a verdict" for Ivanti [V]. |
| **Vendor checkers** | Ivanti ICT runs on the appliance; F5 iHealth (qkview) is a cloud service; the Cisco IOS XE implant check queries the live device [I] | — | — | All fail "offline/static". qkview/UCS and PAN-OS TSFs are tar archives, so parse them with tar + rg + DuckDB and port vendor IOC lists into YARA/Sigma [I]. |

## 10. Containers and supply chain

| Tool | Purpose / what it adds | Install · size | Release | Licence | Offline notes |
|---|---|---|---|---|---|
| **Trivy** | One binary for OS/language vulns, SBOM (CycloneDX/SPDX), secrets and misconfig over image tarballs/rootfs | Static Go · ~100 MB binary + DB "~100MB+" [V: secondary] | Active [I] | Apache-2.0 [I] | DBs ship as OCI artefacts from ghcr [V: trivy.dev]. Run with `--skip-db-update --skip-java-db-update --offline-scan --skip-check-update` [V: trivy.dev]. Note the 2026 supply-chain advice to pin and hash-check the DB [V: dev.to]. |
| **Grype + Syft** (alternative) | SBOM (Syft) + matching (Grype) | Static Go · ~150 MB + DB [I] | Grype v0.122.1, 18 Nov 2026 [V] | Apache-2.0 [V] | `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_VALIDATE_AGE=false`, `grype db import` [V]. DB schema v6 must match the binary. **Pick Trivy *or* Grype, not both.** |
| **osv-scanner** | Lockfile/SBOM matching against OSV, including ecosystems Trivy covers thinly | Static Go · ~30 MB + per-ecosystem zips [I] | v2.7.0 released 12 Oct 2026, adding purl to JSON output [V: google/osv-scanner GitHub release v2.7.0] | Apache-2.0 [V: google/osv-scanner package page] | `--offline` "will not download or update the local database"; pre-seed via `--download-offline-databases` and `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` [V: docs via subagent]. |
| **umoci / skopeo / crane** | Unpack OCI/docker-archive layers with no daemon | apt/static · ~20–40 MB [I] | [I] | Apache-2.0 [I] | Use `umoci unpack --rootless` [I]. Plain `tar` over layer blobs plus whiteout handling also works. |
| **gitleaks** | Secret scanning over repos/files | Static Go · ~20 MB [I] | [I] | MIT [I] | Offline. |
| **TruffleHog** | Secret scanning with 800+ detectors | Static Go · ~80 MB [I] | [I] | AGPL-3.0 [I] | **Must use `--no-verification`** (verification calls live APIs) [I]. Optional if you have gitleaks. |
| **guarddog** | Malicious PyPI/npm package heuristics | pip | [I] | Apache-2.0 [I] | Scan local archives only. The package-name mode fetches online [I]. |

## 11. Offline reference datasets

| Dataset | Size | Cadence | Licence / redistribution in image |
|---|---|---|---|
| **CISA KEV** (JSON/CSV, cisagov/kev-data) | ~1.5 MB [I]; 1,810 entries on 30 Nov 2026 (catalogVersion 2026.11.30) [V: Stingrai analysis of the CISA KEV JSON feed] | Several per week [I] | **CC0 1.0**, "You may use this data in any legal manner" [V: CISA licence via mirrors]. Redistributable. |
| **FIRST EPSS** | ~10 MB CSV.gz daily [I] | Daily | Free with attribution [I]. Redistributable with credit [I]. |
| **NVD JSON 2.0 / cvelistV5** | ~2–4 GB uncompressed [I] | Continuous | NVD is a US-gov work; CVE terms of use [I]. Usually unnecessary if Trivy/Grype DBs are present. |
| **MITRE ATT&CK STIX (enterprise/mobile/ICS), D3FEND, CAPEC, CWE** | ATT&CK ~50–60 MB total [I] | ATT&CK twice a year [I] | ATT&CK Terms of Use permit royalty-free use and redistribution with notice [I]. |
| **LOLBAS / GTFOBins / LOLDrivers / LOOBins / HijackLibs / LOLRMM / LOLApps / Bootloaders.io** | Each <20 MB; LOLDrivers includes Sigma/YARA/hash lists [I] | Weekly–monthly [I] | GPL-3 (LOLBAS, GTFOBins), Apache-2.0 (LOLDrivers) [I]. Check each LICENSE at build. Fine for internal images. |
| **NIST NSRL RDSv3** | Current 2026.12.1 (1 Dec 2026, delta); last full 2026.03.1 [V: NIST]. The Modern .db unzips to **457 GB**, Android to 47 GB [V: GLEAPP PR #245]. Even the 2023 Modern *minimal* zip was 13.5 GB, giving a 113 GB DB [V: truxwiki]. | Quarterly [V] | US-gov public data [I] | **Don't ship the SQLite.** At build, extract distinct SHA-256 (and MD5/SHA-1) into a sorted binary file or bloom filter of a few GB [I]. "Minimal" keeps md5, sha1 and sha256 rows, not SHA-256 only [V: GLEAPP PR]. |
| **CIRCL hashlookup bloom filters** | ~1–2 GB [I] | Periodic [I] | CC-BY [I] | Good compact alternative to self-building from NSRL [I]. |
| **MalwareBazaar / ThreatFox / URLhaus / Feodo / SSLBL exports** | 100 MB–few GB [I] | Daily [I] | abuse.ch data is CC0 [I]; some API access now needs an auth key [I] | Bake in at build. |
| **GeoIP / ASN: DB-IP Lite** | City ~130 MB, ASN ~10 MB MMDB [I] | Monthly [V] | **CC BY 4.0**, no account [V: linklyhq/opensource-analytics] | Best default for redistribution. |
| **GeoIP / ASN: IPinfo Lite** | MMDB 21.27 MB [V: ipinfo.io] | Daily [V] | **CC BY-SA 4.0**; token needed to download [V] | Fine (share-alike applies to the data). |
| **IP2Location LITE** | ~50–150 MB [I] | Twice monthly [V: secondary] | CC BY-SA 4.0; token [V: secondary] | Optional. |
| **iptoasn.com / RouteViews prefix2as** | ~10–30 MB [I] | Hourly–daily [I] | PDDL/public [I] | Good ASN fallback. |
| **Cloud ranges (AWS ip-ranges.json, Azure Service Tags, GCP cloud.json), Tor exit list, Public Suffix List, Tranco top-1M** | <30 MB total [I] | Daily–weekly | Provider terms (free); PSL MPL-2.0; Tranco (attribution) [I] | Critical for "is this IP Azure/AWS?" questions in cloud IR. |
| **YARA: Neo23x0 signature-base** | ~30 MB [I] | Frequent | **DRL 1.1** since 13 Aug 2021; commercial use allowed with author/rule attribution, except rules with a different `license` meta field [V: repo] | Already largely inside YARA Forge [I]. See overlap list. |
| **YARA: ReversingLabs, Elastic protections-artifacts** | ~10 / ~50 MB [I] | Ongoing | MIT / ELv2 [I] | ELv2 is fine for internal use (same terms as detection-rules) [V]. |
| **Sigma extras: Hayabusa rules, SigmaHQ emerging-threats/threat-hunting folders, LOLDrivers Sigma** | ~20 MB [I] | Weekly | DRL 1.1 [I] | Make sure the threat-hunting folder is included; it is noisy but valuable. |

Reject **Malpedia YARA** (CC BY-NC-SA, non-commercial) and **MaxMind GeoLite2** (account-gated EULA, so redistribution in a shared image is legally awkward) [I].

## 12. Reporting

| Tool | Purpose | Install · size | Licence | Notes |
|---|---|---|---|---|
| **pandoc** | Markdown to DOCX/HTML (with `--embed-resources`)/PDF (via typst engine) | Static binary · ~150 MB [I] | GPL-2+ [I] | Pair with typst for PDF and avoid TeX (GBs). |
| **typst** | Fast PDF typesetting from templates | Static Rust · ~40 MB [I] | Apache-2.0 [I] | Pre-download any packages (`@preview/...` fetches online) [I]. |
| **python-docx + docxtpl, openpyxl/xlsxwriter** | Template-based Word/Excel reports | pip · small | MIT/LGPL/BSD [I] | — |
| **matplotlib, networkx, pyvis** | Static charts, graph analysis, interactive HTML graphs | pip | PSF-style/BSD [I] | pyvis: set `cdn_resources="in_line"`, otherwise the HTML loads JS from a CDN [I]. |
| **WeasyPrint** (optional) | HTML/CSS to PDF | pip + Pango (apt) · ~60 MB [I] | BSD-3 [I] | Alternative to typst if you prefer HTML templates. |
| **D2** (optional) | Text-to-diagram (attack paths) to SVG | Static Go · ~40 MB [I] | MPL-2.0 [I] | Mermaid-cli needs Node + headless Chromium; reject. |

ATT&CK Navigator layers: generate the JSON with mitreattack-python (installed). The Navigator itself is a web app; ship the layer only.

## 13. Gaps you didn't list

- **Email:** `libpff` (`pffexport`) or `readpst` (pst-utils) for PST/OST [I, LGPL/GPL]. This is a big hole for BEC cases.
- **Browser:** Hindsight (Chromium, Apache-2.0) [I], plus dissect.target browser plugins [I].
- **File-type ID:** Google **Magika** (Apache-2.0, model bundled, offline) [I] complements `file` on scripts and Office formats.
- **Fuzzy hashing:** **TLSH** (py-tlsh) and **telfhash** for ELF clustering [I]. Imphash already comes via pefile.
- **Authenticode:** **osslsigncode verify** or **signify** (Python) for offline signature/chain inspection. Disable CRL/OCSP [I].
- **Firmware/UEFI:** **UEFIExtract** (BSD-2) [I]. Prefer **unblob** only if binwalk proves insufficient (overlap).
- **Quishing/OCR:** `zbarimg` (LGPL) for QR codes in emails/PDFs; `tesseract` with `eng` data only (~30 MB) [I].
- **RDP bitmap cache:** **bmc-tools** (ANSSI) to rebuild tiles [I].
- **Bulk carving:** **bulk_extractor** (C++, not Java) for emails, URLs, ccns and network packets from raw images/memory [I].
- **Notepad TabState, PSReadLine, ActivitiesCache, Windows Search (SIDR):** covered partly by WxTCmd/dissect. For Search.edb use libesedb (installed) or SIDR [I].

## Java tools (separate verdict)

| Tool | Value | Runtime | Verdict |
|---|---|---|---|
| **Ghidra headless (`analyzeHeadless`)** | Best free decompiler; scriptable; adds what radare2 lacks | JDK 21 + ~0.5–1 GB install [I] | **Worth it only in a "heavy" image variant.** First-pass analysis of a large binary may exceed 20 min; save projects between calls. Apache-2.0 [I]. |
| **jadx (CLI)** | DEX/APK to Java source; the single most useful Android IR tool | JRE ~150–200 MB [I] | **Worth the JRE if you do any Android work.** Apache-2.0 [I]. |
| **apktool** | Resource/manifest decoding, smali | same JRE | Only alongside jadx. androguard covers manifest parsing without Java [I]. |
| **Android Backup Extractor (abe)** | `.ab` to tar | same JRE | Low value: a few lines of Python (zlib + optional AES) replace it [I]. |
| **Autopsy, BEViewer, Burp** | GUI | — | Reject (GUI). |

Recommendation: add a ~180 MB headless JRE **only** if Android IR is in scope (jadx). Ghidra belongs in a separate, larger image tag.

## Rejected candidates (constraint broken)

| Candidate | Constraint broken |
|---|---|
| RITA v5 | Needs a running ClickHouse server [I] |
| Malcolm, Arkime, Timesketch, SOF-ELK, DFIR-IRIS, TheHive, OpenSearch outputs | Persistent server/database |
| Zui/Brim, NetworkMiner, Autopsy, Timeline Explorer, pestudio, EZViewer | GUI (and/or Windows-only) |
| dive | TUI (its CI mode only gives layer efficiency, not forensics) |
| xmount, ewfmount, dislocker-fuse, apfs-fuse, qemu-nbd, vshadowmount, MemProcFS mount, `target-mount` | FUSE/loop/kernel module |
| chipsec | Kernel driver |
| Cuckoo/CAPE sandbox, any detonation | Executes samples |
| hashcat (GPU) | GPU. CPU mode duplicates John [I] |
| Microsoft-Extractor-Suite, Untitled Goose Tool, Hawk, F5 iHealth, Ivanti ICT, Cisco IOS XE live check | Runtime network / on-device |
| PyLingual, ja3er, Semgrep registry rules | Online service. Semgrep registry rules also carry a restrictive rules licence [I] |
| MVT | Consent-restricted licence; not OSI open source [V] |
| Malpedia YARA | CC BY-NC-SA (non-commercial) [I] |
| MaxMind GeoLite2 | Account-gated EULA; redistribution in image [I] |
| kaleido v1, mermaid-cli | Need Chrome/Chromium [I]. Use matplotlib/D2 |
| Rekall, ViperMonkey, container-diff | Dead/archived [I] |
| AppImage builds (iLEAPP/ALEAPP/DIE) | FUSE. Use source/.deb instead |
| JA4+ (non-JA4) in a paid MSSP service | FoxIO 1.1 bans monetisation without an OEM licence [V] |

## Ranked top 15 for a SOC doing IR

1. **dissect**: unprivileged access to E01/VMDK/VHDX/QCOW2, BitLocker/LUKS, APFS/XFS/btrfs/VMFS, UAC and appliance images, with hundreds of artefact plugins. It removes the mount problem.
2. **Zeek 9.0 LTS (one-shot) + ja4/ja4plus**: structured network logs, file extraction and TLS/SSH fingerprinting from any PCAP.
3. **EZ Tools on .NET 10**: industry-standard $MFT/$J, Prefetch, Amcache, Shimcache, SRUM, shellbags, jump lists and Timeline CSVs that analysts and reports expect.
4. **pySigma-backend-sqlite + Zircolite + SigmaHQ cloud/K8s rules**: turns the Sigma you already ship into executable detections over CloudTrail/Entra/M365/GCP/Okta/K8s JSON.
5. **Plaso**: a single super-timeline across artefacts, written to file with no server.
6. **Trivy (with a baked-in DB)**: image layer vulns, SBOM, secrets and misconfig in one static binary.
7. **Volatility 3 offline symbol bundle** (Windows packs + curated Abyss Linux/macOS ISFs + dwarf2json): makes your existing Vol3 actually work offline for non-Windows memory.
8. **unifiedlog_iterator**: the only workable macOS/iOS unified-log parser on Linux.
9. **Detect It Easy (diec) 4.0**: packer/compiler/installer ID that directs every other triage step.
10. **speakeasy 2.0**: emulates shellcode and PE behaviour, filling your emulation gap.
11. **Reference-data bundle** (KEV, EPSS, LOLBAS/GTFOBins/LOLDrivers/HijackLibs, DB-IP/IPinfo Lite, cloud IP ranges, abuse.ch exports, an NSRL-derived hash set): turns raw IOCs into context offline.
12. **Binary Refinery**: chainable decoding and deobfuscation for PowerShell/JS/VBS payloads and embedded blobs.
13. **GoReSym**: Go malware (a large share of modern loaders, RATs and ransomware) becomes readable.
14. **iLEAPP/ALEAPP (from source) + sysdiagnose SAF**: mobile coverage with permissive licences.
15. **7zz + msitools + pyinstxtractor-ng/pycdc + libpff**: handles the containers that phishing actually uses (ISO/VHD/MSI/NSIS/PyInstaller/PST).

Just outside the list: gitleaks, Magika, TLSH, osslsigncode, ilspycmd (cheap once .NET exists), pandoc + typst.

## Do NOT add (and why)
- **Servers and GUIs** (see the rejected table). They break the per-call, fresh-process model.
- **MVT**: the licence imposes consent conditions that a SOC cannot always guarantee.
- **Both Trivy and Grype+Syft**: they duplicate each other's DB of ~100 MB+ and functionality. Choose one; Trivy covers more surface.
- **The full NSRL SQLite**: 113–457 GB. Ship a derived hash set.
- **Full TeX Live**: GBs for PDF output that typst/WeasyPrint provide.
- **ViperMonkey, Rekall, flare-wmi**: unmaintained. dissect.cim covers WMI.
- **Malpedia rules, GeoLite2**: licence/redistribution problems.

## Overlap: not worth the space
- **rizin** (radare2 fork; same CLI niche).
- **LnkParse3** (liblnk installed), **python-evtx** (evtx_dump), **python-registry** (regipy), **analyzeMFT** (EZ/dissect).
- **pyshark** (wraps tshark), **CapTipper/Dshell** (dated; Zeek supersedes them).
- **LOKI/Loki-RS, THOR Lite**: YARA + signature-base, which YARA-X + YARA Forge already cover.
- **chepy** (binref covers it), **qiling** (heavier, GPL; speakeasy covers Windows; add only for Linux/ELF shellcode).
- **unblob** (binwalk installed) unless firmware is a regular case.
- **EvtxECmd** only if you need its Maps; Hayabusa/Chainsaw already cover EVTX detection.

## Caveats
- Not every per-tool release date and licence was re-verified. Everything marked **[I]** must be checked against the project's release page and LICENSE file when you build. Treat sizes as order-of-magnitude.
- Several 2026 data points still come from secondary sources: a dev.to post for the Trivy DB size, third-party Sigma rule counts, and Stingrai's count of KEV entries. They are labelled, but confirm them upstream.
- AGPL (dissect, MemProcFS, TruffleHog) is fine for internal use. If you ever distribute the image outside your organisation, you must offer the corresponding source.
- Offline vulnerability and threat-intel data goes stale. Rebuild the image on a fixed cadence (weekly for KEV/abuse.ch/Trivy DB, quarterly for NSRL), and record each dataset's build date in a manifest the LLM agent can read, so findings state how old their reference data is.
