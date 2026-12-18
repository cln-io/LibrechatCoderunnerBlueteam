# LibreChat code-interpreter sandbox with offline blue-team tools

A build kit for one image: the sandbox runner of
[LibreChat-AI/code-interpreter](https://github.com/LibreChat-AI/code-interpreter) (pinned at commit `c7bf37d`,
v1.11.0) with about 130 offline DFIR and blue-team tools baked into the sandbox root disk: Zeek, Suricata with
ET Open rules, tshark, YARA / YARA-X with YARA Forge, capa, FLOSS, ClamAV, Hayabusa, Chainsaw, Eric Zimmerman's
tools, dissect, Volatility 3, Sleuth Kit, Trivy, Binary Refinery, speakeasy, DuckDB and more. The full list is in
[`blueteam/TOOLS.md`](blueteam/TOOLS.md); it is also baked into the image and printed by `blueteam-tools`.

![Upload a capture, ask a question, get the beaconing address with the command that found it](docs/intro-pcap-beacon.png)

*Illustration, based on demo case 01. Real runs are under [Demos](#demos).*

The model in LibreChat runs these tools through the normal Code Interpreter ("Run Code") on files the user
uploads. The other code-interpreter services and LibreChat itself stay upstream; only the sandbox runner image
changes.

Write-up of how and why it was built, with diagrams and the full tool list:
[Building a blue-team code sandbox for LibreChat on self-hosted models](https://cln.io/blog/building-a-blue-team-code-sandbox-for-librechat-on-self-hosted-models/).

## What changes compared to upstream

All changes to upstream files are in [`blueteam/blueteam.patch`](blueteam/blueteam.patch):

- **Tools**: `api/Dockerfile` runs `blueteam/install-tools.sh` in the stage that builds the sandbox root disk,
  before upstream's hardening step. Apt packages, SHA-256-pinned release binaries, rule sets and wrappers.
  Everything a tool needs at run time lives under `/usr` (the jail mounts no `/etc`, `/opt` or `/var`).
  Python packages come from a pinned lock (`blueteam/requirements.lock`) installed next to upstream's list.
  Perl is kept (upstream deletes it; exiftool, RegRipper and chaosreader need it).
- **Output files**: upstream keeps only files with known extensions in `/mnt/data` between calls. The patch keeps
  every file name (rotated logs, `.pcap`, `.evtx` and extensionless files were silently dropped).
  `SANDBOX_BLUETEAM_ALLOW_ALL_FILES=0` on the runner restores the upstream list, extended with common forensic
  extensions.
- **Upload timeout**: output upload timeout is 30 s plus 1 s per 5 MB instead of a flat 30 s, so big outputs are
  not dropped.
- **Jail resources**: `/tmp` in the jail 1 GB instead of 20 MB, `cgroup_pids_max` 512 instead of 64, the runner's
  `/tmp` tmpfs (which holds every session's `/mnt/data`) 16 GB instead of 1 GB, and `/etc/passwd` / `/etc/group`
  entries for the sandbox uid (capa, FLOSS, john and tcpflow fail without one).
- **Jail shim**: [`blueteam/jailshim.c`](blueteam/jailshim.c), an `LD_PRELOAD` library set only by the .NET (EZ
  tools) and Zeek wrappers. The job seccomp policy answers EPERM to `sched_setaffinity` and `socketpair`;
  CoreCLR treats the first as fatal and Zeek needs a wake-up fd pair. The shim answers inside the process
  (affinity: success; socketpair: a pipe). It does not change what the kernel allows.
- **scapy**: [`blueteam/scapy-patch.py`](blueteam/scapy-patch.py) makes scapy's netlink interface scan return
  nothing and adds a synthetic loopback, so `from scapy.all import *` works without sockets.
- **Small fixes** in the patch for Python 3.14 (pyshark event loop, STPyV8 ICU data path, Binary Refinery units
  that would shadow real tools such as `zstd`).

**The seccomp policy is upstream's, unmodified.** Tools that cannot work under it were dropped (Velociraptor
probes `bpf()`, which the policy kills) rather than loosen it.

## Security stance

- The jail has no network: no lookups, downloads or live capture. Reference data (CISA KEV, EPSS, ATT&CK, LOLBAS,
  GeoIP, ...) is a snapshot taken at build time; `ref-data` prints the fetch dates.
- Upstream's isolation is unchanged: nsjail with its seccomp policy inside the microVM in KVM mode, uid 65534, read-only
  `/usr`. The patch raises resource limits and keeps more files; it does not add capabilities or syscalls.
- This is an analysis sandbox, not a detonation sandbox. Treat every sample as hostile: the tools parse, decode
  and emulate (speakeasy) but nothing should execute sample code. Decoded payloads written to `/mnt/data` are
  just as hostile when downloaded.
- Sample content can contain text aimed at the model. Treat the model's conclusions as leads and check the tool
  output it shows.

## Build

There is no separate Dockerfile in this repo: the build uses upstream's `api/Dockerfile` at the pinned commit,
and `blueteam/blueteam.patch` changes it (see the `api/Dockerfile` part at the top of the patch). `build.sh`
fetches upstream, applies the patch, copies `blueteam/` next to it and builds.

Requirements: an x86_64 Linux host (the image is linux/amd64; emulation takes many hours), Docker with buildx,
git, about 60 GB free disk, and outbound HTTPS to Debian mirrors, GitHub and the other sources listed at the top
of `blueteam/install-tools.sh`. A first build takes roughly 45 to 60 minutes on 16 vCPUs, longer on smaller
hosts; rebuilds reuse cached layers. The result is a ~3 GB `docker save` tarball.

```bash
./build.sh [TAG_SUFFIX]        # default suffix blueteam12; never reuse a tag
```

`build.sh` fetches upstream at the pinned commit, applies the patch, builds the root disk, runs the jail test
(below), builds the final image and writes `out/<image>.tar.gz` plus `.sha256`. The image is
`librechat-ai/code-interpreter-sandbox-runner:sha-c7bf37d-<suffix>`.

Options (environment): `BLUETEAM_CLAMAV_DB=0` (no ClamAV signatures), `BLUETEAM_SURICATA_RULES=0` (no ET Open),
`BLUETEAM_VOL_SYMBOLS=1` (add Volatility 3 symbol packs, ~1 GB), `BUILDER` (buildx builder name, default
`blueteam-sandbox`), `UPSTREAM_DIR` (use an existing upstream checkout).

### On a remote builder

From your workstation, `remote-build.sh` bootstraps the host if needed (`bootstrap-builder.sh`: Docker, buildx,
tmux; Ubuntu/Debian/Amazon Linux 2023), syncs this folder, runs `run.sh` there in tmux (build, then upload with
`send.sh`) and streams the log:

```bash
REMOTE_DIR=/srv/sandbox-build BUILDER=blueteam-sandbox SEND_HOST=https://send.example.org/ \
  SSH_OPTS="-i ~/.ssh/builder" ./remote-build.sh user@host blueteam12
```

- `NO_SEND=1` skips the upload; `FETCH_TARBALL=1` copies the tarball back instead.
- `send.sh` uploads to a [Send](https://github.com/timvisee/send) server with ffsend (pinned, checksum-verified)
  and writes the link and sha256 to `out/SEND.txt` (mode 600). The link contains the decryption key: keep it
  private. `SEND_DOWNLOADS` / `SEND_EXPIRY` set the limits.
- On the builder, `./run.sh --status` and `./run.sh --log` show progress; the folder works without the
  workstation.

### Push to your registry

```bash
REGISTRY=registry.example.org ./import-image.sh out/<image>.tar.gz <sha256>
REGISTRY=registry.example.org ./import-image.sh '<Send link>' <sha256>    # downloads with ffsend first
```

It verifies the sha256, loads, tags and pushes. `PREPULL_HOST=<ssh target>` also pulls it on the host that runs
the sandbox (needed when that host starts the runner with a `docker run` that has no registry credentials).

## Tests during the build

- [`blueteam/smoke.sh`](blueteam/smoke.sh) runs over 100 checks: every tool starts and does one real thing
  (writes and reads a pcap, compiles the YARA rules, cracks a test hash, runs Zeek and Suricata on a pcap, ...).
  Commands that `TOOLS.md` documents are run the way it documents them, on synthetic inputs (Windows artefacts
  from `blueteam/smoke-gen-win.py`, a carving blob, shellcode, signed DLLs already in the image), so a wrong usage
  line fails the build.
- [`blueteam/jail-test.sh`](blueteam/jail-test.sh) runs it inside nsjail on the exact root disk that ships,
  with the argument list (seccomp policy, mounts, uid maps, rlimits) taken from upstream's own
  `api/src/nsjail.ts` `buildArgs()`. It fails if the policy no longer mentions the syscalls the shim works
  around. A test with a simplified policy passed while the real one broke .NET, Zeek and scapy, hence this setup.
- Any failure stops the build before the final image. Remaining differences from a deployment: no cgroup limits
  and no microVM around the jail.

## Deploy

1. Push the image to a registry your code-interpreter deployment can pull from.
2. Replace the sandbox runner image tag (`...code-interpreter-sandbox-runner:sha-c7bf37d...`) with
   `...:sha-c7bf37d-<suffix>`. Keep the other code-interpreter services at upstream `c7bf37d`. Rollback is the
   old tag.
3. Raise the limits below. Upstream defaults suit small scripts; forensic work hits them quickly, and several
   limits are enforced by more than one service, so a value set on one service alone often has no effect.
4. Add the skill (below), or at least tell the model in the agent prompt that the sandbox has offline blue-team
   tools, that `blueteam-tools` lists them and that uploads are in `/mnt/data`.
5. Check: `blueteam-tools` in a chat; upload a pcap and run `zeek-pcap /mnt/data/x.pcap`; a plot still works.

To try it on one machine, follow the [single-host quickstart](deploy/README.md): plain Docker Compose files for
the code interpreter and for LibreChat, key generation, and the LibreChat settings that uploads need before they
reach the sandbox.

A complete example stack with every override below (limits, the gateway startup patch, the KVM launcher,
the object store expiry) is in [`deploy/docker-stack.example.yml`](deploy/docker-stack.example.yml); set the
`CHANGE_ME` values.

Limits that worked for this toolset (names checked against upstream `c7bf37d`):

| Variable | Set on | Upstream default | Value that worked | Why |
|---|---|---|---|---|
| `SANDBOX_MAX_INPUT_FILES` | sandbox runner | 256 | 6000 | above it every call in the session is rejected |
| `SANDBOX_MAX_OUTPUT_FILES` | sandbox runner | 50 | 2000 | files one call may add |
| `EXECUTION_MANIFEST_MAX_OUTPUT_FILES` | api, service-worker | 50 | 2000 | files kept between calls |
| `EXECUTION_MANIFEST_MAX_REQUESTS` | api, service-worker, egress gateway | 1000 | 30000 | file reads/uploads per call |
| `SANDBOX_RUN_MEMORY_LIMIT` (bytes) | sandbox runner, api, service-worker | -1 (nsjail cfg: 512 MiB) | 12884901888 | api/worker send their own per-job value; ClamAV, 7z, Zeek need GBs |
| `SANDBOX_RUN_TIMEOUT` / `SANDBOX_RUN_CPU_TIME` (ms) | sandbox runner | 30000 | 1200000 | 20 min per call |
| `JOB_TIMEOUT` (ms) | api, service-worker, egress gateway | 300000 | 1800000 | must exceed the run timeout, or outputs are lost |
| `SANDBOX_OUTPUT_MAX_SIZE` (bytes of stdout) | sandbox runner | 1024 | 262144 | going over kills the run |
| `SANDBOX_MAX_PROCESS_COUNT` | sandbox runner | 64 | 512 | tshark, Suricata, 7z threads |
| `SANDBOX_MAX_FILE_SIZE` | sandbox runner | 10000000 | 2147483648 | largest file kept between calls |
| `MAX_FILE_SIZE`, `EXECUTION_MANIFEST_MAX_UPLOAD_BYTES`, `EGRESS_GATEWAY_MAX_FILE_BYTES` | api, service-worker, egress gateway, file server | 25 MB / 10 MB | 2147483648 | uploads above it fail with HTTP 413 |
| `LAUNCHER_RAM_MIB` | launcher (KVM) | 2048 | 49152 | the 16 GB `/tmp` tmpfs and concurrent runs live in VM RAM |

### Sizing for a smaller host

The blog post explains this flow step by step: [What lives how long](https://cln.io/blog/building-a-blue-team-code-sandbox-for-librechat-on-self-hosted-models/).

![Lifecycle of a file and of the sandbox: what lives for one call, one chat, some days, or until a restart](docs/lifecycle.svg)

The microVM boots once and every chat shares it. Each call gets its own folder on a RAM disk
inside the VM: kept files are copied in, the code runs, new files are copied out, the folder is
deleted. What a chat keeps between calls lives in the object store until its expiry rule
removes it.

Three numbers decide how much RAM the sandbox needs, and they have to fit inside each other:

- **Workspace** (`BLUETEAM_TMPFS_SIZE`, build time, default `16g`): one RAM disk in the microVM that holds
  `/mnt/data` of every running session. It only uses RAM as it fills. It is the one value baked into the
  image: `BLUETEAM_TMPFS_SIZE=4g ./build.sh`.
- **Per-run memory** (`SANDBOX_RUN_MEMORY_LIMIT`, on runner, api and service-worker): what one Run Code call
  may use. Files the call writes to `/mnt/data` count against it, so it also caps how much one call can
  extract.
- **VM memory** (`LAUNCHER_RAM_MIB`): everything above lives in it. Rule of thumb: workspace + two concurrent
  runs + 2 GiB for the guest, and leave the host what its other services need.

| Host RAM | `BLUETEAM_TMPFS_SIZE` | `SANDBOX_RUN_MEMORY_LIMIT` | `LAUNCHER_RAM_MIB` | Good for |
|---|---|---|---|---|
| 16 GiB | `2g` | 2147483648 (2 GiB) | 8192 | single user: pcaps and EVTX sets up to a few hundred MB, documents, binaries |
| 32 GiB | `6g` | 8589934592 (8 GiB) | 24576 | a small team: multi-GB log bundles, ClamAV, Zeek, small memory images |
| 64 GiB or more | `16g` (default) | 12884901888 (12 GiB) | 49152 | several analysts at once, multi-GB CSV/EVTX extractions |

The middle row is the configuration this kit ran with for most of its testing; the first row is derived
from the rule of thumb and has not been run. Things to keep in step when you go smaller:

- Keep the per-file limits (`SANDBOX_MAX_FILE_SIZE`, `MAX_FILE_SIZE` and friends) at or below the workspace.
- ClamAV loads about 1.5 GiB of signatures: below a 2 GiB per-run limit, build with `BLUETEAM_CLAMAV_DB=0`.
- Lower `SANDBOX_MAX_CONCURRENT_JOBS` and the worker concurrency so that concurrent runs times the per-run
  limit still fits in the VM.
- Tell the model: the skill states the workspace size and the per-call memory as numbers
  ([`blueteam/skill/SKILL.md`](blueteam/skill/SKILL.md), "Files" and "Memory per call"). Change them to your
  values, or the model plans extractions that get killed.
- Signs it is too small: a run ends with `Killed` / exit 137 (per-run limit), or `No space left on device`
  in `/mnt/data` (workspace, shared by all sessions).

Also needed:

- **Egress gateway file names.** The gateway has its own extension allowlist (`BRIDGE_ARTIFACT_EXTENSIONS` in
  `packages/code/src/protocol.ts`) and answers 403 to other names, so outputs are lost even with the runner patch.
  The gateway image runs the TypeScript source with bun, so a startup command can open it:
  `sed -i "/^export function isSupportedBridgeArtifactName/a\  return true;" /packages/code/src/protocol.ts`
  (check with `grep` that it applied).
- **Gateway header size.** The egress grant header grows with the number of files; bun's 16 KiB default gives
  HTTP 431 at about 70 files. Start the gateway with `bun --max-http-header-size=1048576 ...`.
- **Storage.** Nothing in upstream deletes old session files from the object store; set an expiry rule on the
  bucket.
- **LibreChat** has its own upload size and timeout limits for code files, and its browser client maps file
  extensions to MIME types; very large or unusual uploads may need changes there too. This kit does not touch
  LibreChat.

## LibreChat skill

[`blueteam/skill/SKILL.md`](blueteam/skill/SKILL.md) tells the model how to work in this sandbox: which tool for
which input, the file and memory limits, and known pitfalls. Package it as a folder and upload it in LibreChat:

```bash
mkdir -p /tmp/skill/blueteam-sandbox && cp blueteam/skill/SKILL.md /tmp/skill/blueteam-sandbox/
(cd /tmp/skill && zip -r blueteam-sandbox.zip blueteam-sandbox)
```

The skill states the limits from the table above (12 GiB per call, 2000/6000 files, 20 min, ~250,000 characters
of output); edit it if yours differ. Uploading a new zip creates a new skill: re-attach it in every agent that
used the old one.

## Tools

Everything runs offline inside the sandbox. Usage lines for each tool are in [`blueteam/TOOLS.md`](blueteam/TOOLS.md)
(printed in the sandbox by `blueteam-tools`).

**PCAP / network**
- tshark, capinfos, editcap, mergecap, text2pcap (Wireshark), tcpdump
- Zeek (`zeek-pcap`, JSON logs), zeek-cut
- Suricata with ET Open rules (`suricata-pcap`)
- tcpflow, ngrep, chaosreader, nfdump + nfpcapd, argus-client (reads Argus files made elsewhere), p0f
- ja4plus (JA4 / JA4S / JA4H / JA4X / JA4SSH / JA4T)
- Python: scapy, dpkt, pyshark, dnslib, impacket

**Malware / binary triage**
- file, strings, xxd, hexyl, binwalk, upx, pev (readpe, pescan, peldd), osslsigncode
- YARA and YARA-X with the YARA Forge rule set
- capa (with rules and signatures), FLOSS, radare2, capstone (cstool)
- ClamAV with baked signatures (`clamscan-bt`)
- ssdeep, hashdeep, Python: pefile, lief, pyelftools, ppdeep, tlsh, python-magic, yara-python
- Office / PDF / mail: oletools (olevba, oleid, rtfobj, mraptor), msoffcrypto-tool, pdfid, peepdf, qpdf, mutool,
  exiftool, exiv2, extract_msg, mail-parser, ripmime, munpack
- Installers: innoextract, msitools (msiextract), autoit-ripper
- Speakeasy (Windows PE / shellcode emulation), Binary Refinery, redress and GoReSym (Go), dnfile / dncil (.NET)

**Windows logs / artefacts**
- Hayabusa, Chainsaw (with SigmaHQ rules), evtx_dump, evtxexport, python-evtx
- RegRipper, regfexport, regipy, python-registry
- libyal tools: esedbexport, lnkinfo, msiecfexport, olecfexport, vshadowinfo, fvdeinfo
- Eric Zimmerman tools: MFTECmd, PECmd, AmcacheParser, AppCompatCacheParser, SBECmd, JLECmd, LECmd,
  RECmd, RBCmd, EvtxECmd; SRUM with dissect-sru (SrumECmd needs Windows and is not included)
- dissect (target-info, target-query, target-fs) on E01, raw, VMDK, VHD/VHDX, QCOW2 and collection archives

**Disk / carving / containers**
- The Sleuth Kit (mmls, fls, icat, tsk_recover, mactime, sorter; raw, split raw, E01, VMDK, VHD, VHDX), ewfinfo / ewfexport,
  PhotoRec / TestDisk, foremost, scalpel, dc3dd, dcfldd
- 7z, unar, cabextract, zstd, lz4, lzip, brotli, cpio, rpm2cpio, xz
- qemu-img, vmdkinfo, vhdiinfo, qcowinfo, bdeinfo (BitLocker), luksdeinfo, fsapfsinfo, vslvminfo
- readpst (PST / OST), unifiedlog_iterator (macOS / iOS unified logs), ausearch / aureport (Linux audit), zbarimg (QR)

**Detection engineering / intel**
- sigma-cli with pySigma (Splunk, Lucene / Elasticsearch and SQLite backends)
- Trivy with an offline vulnerability DB (rootfs, fs, image, SBOM, secret scanning)
- Reference data: CISA KEV, EPSS, MITRE ATT&CK, LOLBAS, LOLDrivers, HijackLibs, LOLRMM, GTFOBins, Tor exit nodes,
  Public Suffix List, AWS / GCP IP ranges, DB-IP Lite city and ASN (`ref-data` shows the fetch dates)
- Python: stix2, pymisp, mitreattack-python, iocextract, ioc-finder, tldextract, dnspython

**Memory**
- Volatility 3 (no symbol tables by default: upload the ISF for the image, or build with `BLUETEAM_VOL_SYMBOLS=1`)

**Data / reporting**
- DuckDB, polars, pandas, sqlite3, miller (mlr), jq, yq, xmlstarlet, ripgrep, graphviz
- openssl, gpg (verify, inspect, symmetric decrypt), rnp (OpenPGP keys, encrypt / decrypt / sign without an agent),
  John the Ripper (core: crypt(3) hashes)
- pandoc, python-docx, openpyxl, matplotlib, networkx
- steghide, stegseek, outguess

## Known limitations

- Offline only. No VirusTotal, WHOIS or DNS; reference data and the Trivy DB are as old as the image.
- Volatility 3 has no symbol tables by default (`BLUETEAM_VOL_SYMBOLS=1` adds the old public packs): without a
  matching symbol file every windows.*/linux.*/mac.* plugin fails and only symbol-free plugins (banners) run.
- No gpg-agent (the seccomp policy denies its AF_UNIX socket): gpg verifies, inspects and decrypts symmetric files;
  secret-key work goes through rnp. Argus cannot turn a pcap into flows in the sandbox; `ra` reads uploaded files.
- `ngrep`, `tcpdump`, `p0f` and friends only read files; there are no interfaces.
- No mounting (FUSE, loop, nbd): disk images are read with dissect, Sleuth Kit and the libyal tools.
- Debian's libewf exports its own old libbfio, which crashed the Sleuth Kit on E01. The build links libewf first into
  every Sleuth Kit binary (`patchelf --add-needed`), so E01 works however the tool is called (PATH, full path, sorter).
- Carving: scalpel's shipped rules give exact sizes for png and for JFIF jpg without an embedded thumbnail (with one, the
  jpg is cut at the thumbnail's end); a pdf ends right after its first `%%EOF`, so a trailing newline is lost and the hash
  differs; Exif jpg and gif may carry trailing bytes; pst/ost have no end marker. foremost does not carve Word files as
  `doc` (only as `ole`, size not exact). PhotoRec gives exact sizes for most types (a tif came out padded).
- No ptrace (gdb, strace) and no sockets, by the seccomp policy.
- Output per call is capped by `SANDBOX_OUTPUT_MAX_SIZE`; printing more kills the call.
- File counts: above `SANDBOX_MAX_INPUT_FILES` files in a session, every later call is rejected and the user has
  to start a new chat. Tools that write thousands of files (carving, `tshark --export-objects`) should write to
  `/tmp` and keep an archive in `/mnt/data`. The skill explains this to the model.
- `/mnt/data` and `/tmp` are RAM; files written there count against the per-run memory limit.
- ClamAV needs about 1 GB RAM to load its signatures.
- linux/amd64 only.

## Demos

In short (illustrations, based on the cases below):

![Deleted files recovered from a disk image](docs/intro-usb-deleted.png)

![A webshell's commands decoded from the access log](docs/intro-weblogs-webshell.png)

`demo/` has five small, synthetic cases to try the sandbox with: a network intrusion PCAP, an obfuscated
(inert) script to deobfuscate, a USB disk image with deleted files, web server logs from a compromise, and a
vulnerability scan plus EDR alert to prioritise. Each folder has the input files, a one-line `prompt.txt`, a
`README.md` answer key and the generator in `src/`. All data is made up (documentation IP ranges, `.test`/`.example`
domains); there is no malware in them.

The screenshots below are real runs in LibreChat with the image built from this repo, each from the one-line
prompt in the demo's `prompt.txt` (the last one used the longer prompt from that demo's README).

The agent lists its own tools:

![blueteam-tools inventory printed in the sandbox](demo/screenshots/00-blueteam-tools-inventory.png)

**01 Network intrusion (PCAP)**: "Workstation looks hacked. What happened? Timeline, IOCs, next steps."

![Decoding the implant's check-in out of the capture](demo/screenshots/01-network-intrusion-tools.png)
![Timeline and IOCs from the capture](demo/screenshots/01-network-intrusion-answer.png)

**02 Obfuscated script**: "Got this in an email attachment. Don't run it. Deobfuscate it."

![Static deobfuscation of the script, layer by layer](demo/screenshots/02-js-dropper-tools.png)
![What the script would do, and why this sample is inert](demo/screenshots/02-js-dropper-answer.png)

**05 USB disk image**: "Recover deleted files and tell me what the user did, with a timeline."

![Recovering deleted files from the NTFS image with Sleuth Kit](demo/screenshots/05-usb-insider-tools.png)
![Deleted files, a hidden stream and a renamed PDF](demo/screenshots/05-usb-insider-answer.png)

**06 Web server compromise (logs)**: "How did they get in, what did they do, when?"

![Decoding the webshell commands from the access log](demo/screenshots/06-web-server-tools.png)
![Entry path and timeline from three log files](demo/screenshots/06-web-server-answer.png)

**07 Threat intel enrichment**: scan export joined offline against CISA KEV and EPSS.

![Scan CVEs joined against KEV and EPSS: several CVSS 9.8 findings are not urgent](demo/screenshots/07-threat-intel-tools.png)

## Adding a tool

- Debian package: add it to `blueteam/apt-packages.txt` (check it exists on trixie amd64).
- Python package: add it to `blueteam/requirements.in` and run `blueteam/lock.sh` (needs `uv`). Check that no
  security library was downgraded (`grep -E '^(cryptography|pycryptodome)==' blueteam/requirements.lock`).
- Release binary: add a `dl URL SHA256 FILE` line to `install-tools.sh` (GitHub's `assets[].digest` gives the
  hash).
- Anything with config or rules goes under `/usr/share/blueteam`; wrappers go in `/usr/local/bin`.
- Add a line to `TOOLS.md` and a check to `smoke.sh`, bump the tag suffix, rebuild.

## Files

| File | Role |
|---|---|
| `build.sh` | build on an x86_64 Linux host: upstream + patch, root disk, jail test, final image, tarball |
| `remote-build.sh` | drive a build on a remote host over ssh |
| `bootstrap-builder.sh` | one-time builder setup (Docker, buildx, tmux, work folder) |
| `run.sh` | entry point on the builder: build + upload in tmux, `--status`, `--log`, `--fg` |
| `send.sh` | upload the tarball to a Send server with ffsend |
| `import-image.sh` | verify, load, tag and push the image to your registry |
| `blueteam/blueteam.patch` | all changes to upstream files |
| `blueteam/install-tools.sh` | tools, rule sets, reference data and wrappers (runs in the image build) |
| `blueteam/apt-packages.txt` | Debian 13 packages |
| `blueteam/requirements.in`, `constraints.txt`, `upstream-packages.in`, `requirements.lock`, `lock.sh` | Python packages and the lock |
| `blueteam/jailshim.c`, `blueteam/scapy-patch.py` | workarounds for the seccomp policy (see above) |
| `blueteam/smoke.sh`, `blueteam/smoke-gen-win.py`, `blueteam/jail-test.sh` | build-time tests (the generator writes synthetic Windows artefacts) |
| `blueteam/TOOLS.md` | tool index, baked into the image |
| `blueteam/skill/SKILL.md` | LibreChat skill |
| `blueteam/blueteam5-research.md` | tool evaluation that informed later additions |

## Licence

This project is licensed under the Apache License 2.0 (see `LICENSE` and `NOTICE`), the same as upstream.

Upstream code-interpreter is licensed under the Apache License 2.0 (see its `LICENSE` and `NOTICE`, copyright
ClickHouse, Inc.). `blueteam/blueteam.patch` modifies upstream files; the upstream parts it contains and the
modified files it produces remain under Apache-2.0. Every tool installed into the image keeps its own licence
(GPL, AGPL, BSD, MIT, Apache and others). If you distribute a built image, you take on those licences'
obligations (for example source offers for GPL/AGPL components such as dissect).

### Third-party data downloaded at build time

These are fetched by `install-tools.sh` and baked into the image. Check their terms before redistributing a
built image:

- ClamAV signature databases (database.clamav.net, Cisco Talos terms); off with `BLUETEAM_CLAMAV_DB=0`.
- Emerging Threats Open Suricata rules (rules.emergingthreats.net); off with `BLUETEAM_SURICATA_RULES=0`.
- YARA Forge rule set (aggregated rules, licence per rule in its metadata, some non-commercial).
- SigmaHQ rules (Detection Rule License), Hayabusa and Chainsaw rules, capa rules.
- DB-IP Lite City/ASN (CC BY 4.0; show "IP Geolocation by DB-IP" with results).
- MITRE ATT&CK (MITRE terms of use), CISA KEV, FIRST EPSS, LOLBAS, LOLDrivers, HijackLibs, LOLRMM, GTFOBins,
  Tor exit list, Public Suffix List, AWS and GCP IP ranges.
- Trivy vulnerability DB (aggregated from many advisory sources).
- Volatility 3 symbol packs, only with `BLUETEAM_VOL_SYMBOLS=1` (derived from vendor debug symbols).
- Eric Zimmerman's tools and the .NET runtime (downloaded binaries, own licences).
