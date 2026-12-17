#!/bin/bash
# Runs as root inside stage `sandbox-build` of api/Dockerfile, BEFORE upstream's hardening step
# (which deletes apt/dpkg and strips setuid bits). Needs internet: Debian mirror, GitHub, and
# (optional) database.clamav.net / rules.emergingthreats.net / downloads.volatilityfoundation.org,
# download.opensuse.org (Zeek), builds.dotnet.microsoft.com, download.ericzimmermanstools.com, the Trivy DB
# registry and the reference-data sources listed near the end.
#
# The jail only bind-mounts /usr (read-only) plus /tmp, /mnt/data and /pkgs: NOT /etc, /opt, /var.
# So everything a tool needs at run time must live under /usr; configs and rules go to
# /usr/share/blueteam and wrappers in /usr/local/bin point the tools there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
BT=/usr/share/blueteam
BIN=/usr/local/bin
CLAMAV_DB=${BLUETEAM_CLAMAV_DB:-1}
TRIVY_DB=${BLUETEAM_TRIVY_DB:-1}
REF_DATA=${BLUETEAM_REF_DATA:-1}
VOL_SYMBOLS=${BLUETEAM_VOL_SYMBOLS:-0}
SURICATA_RULES=${BLUETEAM_SURICATA_RULES:-1}

dl() {  # dl URL SHA256 OUT
  curl -fsSL --retry 5 --retry-all-errors -o "$3" "$1"
  echo "$2  $3" | sha256sum -c - >/dev/null || { echo "SHA256 MISMATCH for $1" >&2; exit 1; }
}
dl512() {  # dl512 URL SHA512 OUT
  curl -fsSL --retry 5 --retry-all-errors -o "$3" "$1"
  echo "$2  $3" | sha512sum -c - >/dev/null || { echo "SHA512 MISMATCH for $1" >&2; exit 1; }
}

# ---------------------------------------------------------------- apt
export DEBIAN_FRONTEND=noninteractive
echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections
mapfile -t pkgs < <(sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$here/apt-packages.txt")
apt-get update
apt-get install -y --no-install-recommends "${pkgs[@]}"

mkdir -p "$BT/rules" /tmp/bt && cd /tmp/bt

# ---------------------------------------------------------------- pinned GitHub binaries
dl https://github.com/radareorg/radare2/releases/download/6.2.6/radare2_6.2.6_amd64.deb \
   0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f radare2.deb
apt-get install -y --no-install-recommends ./radare2.deb

dl https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz \
   d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8 yara-x.tgz
tar xzf yara-x.tgz && install -m0755 "$(find . -type f -name yr | head -1)" "$BIN/yr"

# Velociraptor: REMOVED in blueteam6. It probes bpf() at start; the job seccomp policy KILLs bpf, which ends only
# that thread, and the Go process then hangs until the call times out. Making it work needs a policy change
# (bpf KILL -> ERRNO); the decision (2026-12-14) is to keep the upstream policy untouched and drop the tool.

dl https://github.com/omerbenamram/evtx/releases/download/v0.16.1/evtx_dump-v0.16.1-x86_64-unknown-linux-musl \
   09b4465d3738c9d6ffe23c24375d73231e01341fe7d94339c00e51db76ce9a5d evtx_dump
install -m0755 evtx_dump "$BIN/evtx_dump"

dl https://github.com/mikefarah/yq/releases/download/v4.54.3/yq_linux_amd64 \
   129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973 yq
install -m0755 yq "$BIN/yq"

# Hayabusa: the release zip carries its own rules/ and config/; it finds them next to its binary.
dl https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-musl.zip \
   cc9c2e6fd45157f471ba5b79863f0e1981457ee965b1ce99273d46bf88b01274 hayabusa.zip
mkdir -p /usr/local/lib/hayabusa && unzip -q hayabusa.zip -d /usr/local/lib/hayabusa
hb=$(find /usr/local/lib/hayabusa -maxdepth 1 -type f -name 'hayabusa*' ! -name '*.zip' | head -1)
mv "$hb" /usr/local/lib/hayabusa/hayabusa && chmod 0755 /usr/local/lib/hayabusa/hayabusa
cat > "$BIN/hayabusa" <<'EOF'
#!/bin/sh
# Hayabusa 4.5.2. It finds rules/ and config/ next to its binary, so relative paths work too.
#   hayabusa dfir-timeline -d /mnt/data/logs -o /mnt/data/timeline.csv   (-t json|jsonl for JSON; hayabusa help)
# blueteam8: v4 merged csv-timeline and json-timeline into dfir-timeline; the old names still work here.
# The scan wizard panics without a terminal, and the sandbox never has one ("not a terminal", rc=101):
# add -w (--no-wizard) to the two commands that have the wizard, unless given (clap rejects it twice).
H=/usr/local/lib/hayabusa/hayabusa
case "$1" in
  csv-timeline)  shift; set -- dfir-timeline "$@";;
  json-timeline) shift; set -- dfir-timeline -t json "$@";;
esac
case "$1" in
  dfir-timeline|pivot-keywords-list)
    for a in "$@"; do case "$a" in --no-wizard|--help) exec "$H" "$@";; --*) ;; -*w*|-*h*) exec "$H" "$@";; esac; done
    c=$1; shift; exec "$H" "$c" -w "$@";;
esac
exec "$H" "$@"
EOF
chmod 0755 "$BIN/hayabusa"

# Chainsaw: binary from the release, sigma mappings + its own rules from the tagged source.
dl https://github.com/WithSecureLabs/chainsaw/releases/download/v2.18.1/chainsaw_x86_64-unknown-linux-gnu.tar.gz \
   903c993dcf43455992863437b0215e6d79a7746d6a362c50401ed3373073f901 chainsaw.tgz
dl https://codeload.github.com/WithSecureLabs/chainsaw/tar.gz/refs/tags/v2.18.1 \
   68b9abf1037ab0460554cfc3fa1d2d79505204fa2fea2b2b0547e39d5a99603e chainsaw-src.tgz
tar xzf chainsaw.tgz && install -m0755 "$(find . -type f -name chainsaw | head -1)" "$BIN/chainsaw"
mkdir -p "$BT/chainsaw" && tar xzf chainsaw-src.tgz -C "$BT/chainsaw" --strip-components=1 \
  chainsaw-2.18.1/mappings chainsaw-2.18.1/rules

# ---------------------------------------------------------------- rule sets
dl https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_all_rules.zip \
   5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085 sigma.zip
mkdir -p "$BT/rules/sigma" && unzip -q sigma.zip -d "$BT/rules/sigma"

dl https://github.com/YARAHQ/yara-forge/releases/download/20261206/yara-forge-rules-full.zip \
   ece86369a161cbc127dd85717830c05d05c1cc8d1359513cfe4eb67ddf264fb0 yara-forge.zip
mkdir -p "$BT/rules/yara" && unzip -q -j yara-forge.zip '*.yar' -d "$BT/rules/yara"

# capa (pip package flare-capa==10.0.0) needs its rules and FLIRT signatures on disk.
dl https://codeload.github.com/mandiant/capa-rules/tar.gz/refs/tags/v10.0.0 \
   3d14dbdaf5b71731e42395ed5fa4d287418e6a2e5d6b0a348c7fd9fbe1699611 capa-rules.tgz
dl https://codeload.github.com/mandiant/capa/tar.gz/refs/tags/v10.0.0 \
   d3f6006ad61e6591896f524566c191eca89c6220611969e1bd485bd9a1098180 capa-src.tgz
mkdir -p "$BT/capa/rules" "$BT/capa/sigs"
tar xzf capa-rules.tgz -C "$BT/capa/rules" --strip-components=1
tar xzf capa-src.tgz -C "$BT/capa/sigs" --strip-components=2 capa-10.0.0/sigs

# ---------------------------------------------------------------- suricata (offline pcap mode)
mkdir -p "$BT/suricata"
cp -a /etc/suricata "$BT/suricata/etc"
if [ "$SURICATA_RULES" = 1 ]; then
  # ET Open (the default source): needs rules.emergingthreats.net at build time.
  suricata-update --no-test --no-reload -D /tmp/bt/suricata-data
  cp /tmp/bt/suricata-data/rules/suricata.rules "$BT/suricata/suricata.rules"
else
  : > "$BT/suricata/suricata.rules"
fi
cat > "$BIN/suricata-pcap" <<EOF
#!/bin/sh
# suricata-pcap FILE.pcap [OUTDIR]   (default OUTDIR /mnt/data/suricata-out: eve.json, fast.log)
[ -n "\$1" ] || { echo "usage: suricata-pcap FILE.pcap [OUTDIR]" >&2; exit 64; }
out=\${2:-/mnt/data/suricata-out}; mkdir -p "\$out"
exec suricata -k none -r "\$1" -l "\$out" \\
  -c $BT/suricata/etc/suricata.yaml -S $BT/suricata/suricata.rules \\
  --set classification-file=$BT/suricata/etc/classification.config \\
  --set reference-config-file=$BT/suricata/etc/reference.config \\
  --set threshold-file=$BT/suricata/etc/threshold.config \\
  --set unix-command.enabled=no
EOF
chmod 0755 "$BIN/suricata-pcap"

# ---------------------------------------------------------------- clamav (signatures baked in)
if [ "$CLAMAV_DB" = 1 ]; then
  mkdir -p "$BT/clamav"
  printf 'DatabaseMirror database.clamav.net\nDatabaseOwner root\nDatabaseDirectory %s\n' "$BT/clamav" > /tmp/bt/freshclam.conf
  freshclam --config-file=/tmp/bt/freshclam.conf --foreground --stdout
  cat > "$BIN/clamscan-bt" <<EOF
#!/bin/sh
# ClamAV with the signatures baked at image build time (date: $(date -u +%F)). Loading them takes ~1 GB RAM.
exec clamscan -d $BT/clamav "\$@"
EOF
  chmod 0755 "$BIN/clamscan-bt"
fi

# ---------------------------------------------------------------- volatility3 symbols (optional, large)
if [ "$VOL_SYMBOLS" = 1 ]; then
  mkdir -p "$BT/volatility3/symbols"
  for os in windows linux mac; do
    curl -fsSL --retry 5 --retry-all-errors -o "$BT/volatility3/symbols/$os.zip" "https://downloads.volatilityfoundation.org/volatility3/symbols/$os.zip"
  done
fi

# ---------------------------------------------------------------- /usr/sbin tools onto the sandbox PATH
# Debian installs john in /usr/sbin, which is not on the sandbox PATH, and reads its config from
# /etc/john, which the sandbox jail does not have (blueteam1, 2026-12-11: "fopen:
# /etc/john/john.conf: No such file or directory"). Debian ships core John 1.9.0: it has no
# --config option, the path is compiled in. So copy the binary with that path changed to
# /usr/john (same length, only 3 bytes change) and put the config there.
[ -f /etc/john/john.conf ] || { echo "ERROR: /etc/john/john.conf missing after apt install"; exit 1; }
[ "$(grep -c -a /etc/john /usr/sbin/john)" = 1 ] || { echo "ERROR: john binary layout changed, recheck the path patch"; exit 1; }
rm -rf /usr/john && mkdir -p /usr/john && cp -a /etc/john/. /usr/john/
sed 's|/etc/john|/usr/john|g' /usr/sbin/john > "$BIN/john" && chmod 0755 "$BIN/john"
[ "$(cmp -l /usr/sbin/john "$BIN/john" | wc -l)" = 3 ] || { echo "ERROR: john path patch changed more than 3 bytes"; exit 1; }
# Prove it works without /etc/john (as in the sandbox) with a real crack: fail the build otherwise.
jt=$(mktemp -d)
echo "alice:$(openssl passwd -1 -salt ab summer2026)" > "$jt/h"; printf 'winter\nsummer2026\n' > "$jt/w"
mv /etc/john /etc/john.bt-off
( cd "$jt" && HOME="$jt" "$BIN/john" --wordlist="$jt/w" "$jt/h" >/dev/null 2>&1; HOME="$jt" "$BIN/john" --show "$jt/h" ) | grep -q '^alice:summer2026' && ok=1 || ok=0
mv /etc/john.bt-off /etc/john; rm -rf "$jt"
[ "$ok" = 1 ] || { echo "ERROR: patched john does not work without /etc/john"; exit 1; }

# ---------------------------------------------------------------- sleuthkit: E01 fix (blueteam8, linkage since blueteam9)
# TSK on E01 segfaulted (rc 139). Debian libewf2 20140816 bundles and EXPORTS an old libbfio; mmls/fls/img_stat NEED the
# system libbfio.so.1 directly (and libvmdk via libtsk), so libewf's internal libbfio calls bind to the newer copies
# (different structs). blueteam8 preloaded libewf from wrappers in /usr/local/bin, but /usr/bin/mmls by full path, sorter
# (BIN_DIR="/usr/bin") and subprocess calls with an absolute path still crashed. blueteam9 fixes the binaries themselves:
# libewf.so.2 becomes their FIRST DT_NEEDED entry (patchelf inserts at the top), so it is loaded before libbfio and its
# own copy wins, exactly like the preload. Checked in nsjail 2026-12-16 on copies patched the same way: /path/mmls,
# Python subprocess with an absolute path, sorter, tsk_recover, caller's LD_PRELOAD, E01 and raw all OK.
EWF=/usr/lib/x86_64-linux-gnu/libewf.so.2
[ "$(nm -D --defined-only "$EWF" | grep -c ' libbfio_')" -gt 0 ] || echo "NOTE: libewf no longer exports libbfio; TSK patch may be unnecessary"
apt-get install -y --no-install-recommends patchelf
n=0
# No `objdump | grep -q` / `| awk ... exit` here: with pipefail an early reader exit kills objdump with SIGPIPE and the
# pipeline "fails" at random (blueteam12 build: tsk_recover was skipped that way). Read the whole output first.
first_needed() { local o; o=$(objdump -p "$1" 2>/dev/null) || return 1; awk '/NEEDED/{if(!d){print $2; d=1}}' <<<"$o"; }
for f in /usr/bin/* /usr/sbin/*; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  o=$(objdump -p "$f" 2>/dev/null) || continue
  case "$o" in *NEEDED*libtsk*) ;; *) continue;; esac
  [ "$(first_needed "$f")" = libewf.so.2 ] || patchelf --add-needed libewf.so.2 "$f"
  [ "$(first_needed "$f")" = libewf.so.2 ] || { echo "ERROR: libewf is not the first NEEDED of $f" >&2; exit 1; }
  n=$((n+1))
done
for f in mmls fls icat img_stat tsk_recover; do
  [ "$(first_needed /usr/bin/$f)" = libewf.so.2 ] || { echo "ERROR: /usr/bin/$f not patched" >&2; exit 1; }
done
[ "$n" -ge 20 ] || { echo "ERROR: only $n TSK binaries patched" >&2; exit 1; }
apt-get purge -y patchelf
echo "sleuthkit: libewf linked first in $n binaries"

# ---------------------------------------------------------------- foremost / scalpel: default configs under /usr
# Both read their default config from /etc, which the jail does not have (blueteam7: "foremost: /etc/foremost.conf:
# No such file or directory", scalpel "Couldn't open configuration file: /etc/scalpel/scalpel.conf"). Ship configs in
# $BT and add -c unless the caller gives one. foremost must not get -c twice: it then reads the first config as an image.
[ -s /etc/foremost.conf ] || { echo "ERROR: /etc/foremost.conf missing after apt install" >&2; exit 1; }
mkdir -p "$BT/foremost" "$BT/scalpel"
# Debian's foremost.conf has every line commented out: foremost then carves all its built-in types (or -t jpg,pdf,...).
cp /etc/foremost.conf "$BT/foremost/foremost.conf"
# Debian's scalpel.conf also has every line commented out, and scalpel then carves nothing. blueteam9 rules, checked in
# the jail 2026-12-16 on generated files: forward search = first footer after the header (exact size), REVERSE = last
# footer within max-size (complete file, may carry trailing bytes). png and JFIF jpg: exact, except a JFIF jpg with an
# embedded Exif thumbnail, which is cut at the thumbnail's FFD9 (blueteam9 audit). pdf ends right after its first %%EOF: a
# trailing newline is lost (hash differs) and a pdf with incremental updates is cut short. A footer "%%EOF?" (wildcard)
# keeps one byte more (exact for "%%EOF\n", +1 byte without EOL, -1 with CRLF) and "%%EOF\x0a" overruns pdfs without EOL
# (blueteam10 probe): no rule is exact for every pdf, so the plain footer stays. Exif jpg and gif use REVERSE: a forward
# search stops at an embedded thumbnail's FFD9 / at a 00 3B inside the image data. pst/ost (PST "SM", OST "SO" at offset 8)
# have no end marker: chunk of max-size or to the end of the image. No bmp/tif (no end marker: use foremost for bmp).
# zip/exe: use foremost (it parses them).
cat > "$BT/scalpel/scalpel.conf" <<'EOF'
# blueteam scalpel.conf: ext  case-sensitive  max-size  header  [footer]  [REVERSE|NEXT]   (own config: scalpel -c FILE)
gif	y	2000000		\x47\x49\x46\x38\x37\x61	\x00\x3b	REVERSE
gif	y	2000000		\x47\x49\x46\x38\x39\x61	\x00\x3b	REVERSE
jpg	y	20000000	\xff\xd8\xff???JFIF		\xff\xd9
jpg	y	10000000	\xff\xd8\xff???Exif		\xff\xd9	REVERSE
png	y	20000000	\x89PNG\x0d\x0a\x1a\x0a	IEND\xaeB\x60\x82
pdf	y	20000000	%PDF-	%%EOF
pst	y	500000000	!BDN????SM
ost	y	500000000	!BDN????SO
EOF
for t in foremost scalpel; do
  cat > "$BIN/$t" <<EOF
#!/bin/sh
# $t with the config $BT/$t/$t.conf (the jail has no /etc). Your own -c FILE replaces it.
for a in "\$@"; do case "\$a" in -c|-c?*) exec /usr/bin/$t "\$@";; esac; done
exec /usr/bin/$t -c $BT/$t/$t.conf "\$@"
EOF
  chmod 0755 "$BIN/$t"
done

# ================================================================ blueteam5 additions
# ---------------------------------------------------------------- Zeek 9.0 LTS (pcap -> structured logs)
# Not in Debian 13. The upstream package installs to /opt/zeek, which the jail does not mount, so
# move it under /usr/local and point Zeek at its scripts and plugins with env vars
# (checked 2026-12-11: without them "can't find base/init-bare.zeek"; with them dns.log/conn.log are written).
dl https://download.opensuse.org/repositories/security:/zeek/Debian_13/amd64/zeek-9.0-core_9.0.2-0_amd64.deb \
   7836dd06fc5c6c7cc4441c9b667fc99c24db62a709bb3669d627716374e54d19 zeek-core.deb
apt-get install -y --no-install-recommends ./zeek-core.deb
rm -rf /usr/local/zeek && mv /opt/zeek /usr/local/zeek
cat > "$BIN/zeek" <<'EOF'
#!/bin/sh
Z=/usr/local/zeek
export ZEEKPATH=".:$Z/share/zeek:$Z/share/zeek/policy:$Z/share/zeek/site:$Z/share/zeek/builtin-plugins"
export ZEEK_PLUGIN_PATH="$Z/lib/zeek/plugins"
# blueteam6: the job seccomp policy denies socketpair ("Failed to initialize kqueue: Operation not permitted");
# the shim gives Zeek a pipe for its wake-up pair instead (blueteam/jailshim.c).
export LD_PRELOAD=/usr/lib/blueteam/jailshim.so
exec "$Z/bin/zeek" "$@"
EOF
cat > "$BIN/zeek-pcap" <<'EOF'
#!/bin/sh
# zeek-pcap FILE.pcap [OUTDIR]   (default OUTDIR /mnt/data/zeek-out: conn.log, dns.log, http.log, ssl.log ... as JSON lines)
[ -n "$1" ] || { echo "usage: zeek-pcap FILE.pcap [OUTDIR]" >&2; exit 64; }
f=$(readlink -f "$1"); out=${2:-/mnt/data/zeek-out}; mkdir -p "$out" && cd "$out" || exit 1
zeek -C -r "$f" LogAscii::use_json=T && ls -la "$out"
EOF
chmod 0755 "$BIN/zeek" "$BIN/zeek-pcap"
ln -sf /usr/local/zeek/bin/zeek-cut "$BIN/zeek-cut"
# /usr/bin/upx, lzip, lzma, pager, which ... are links into /etc/alternatives, which the jail does not have
# ("upx: command not found", blueteam4; lzip the same way, blueteam5). Give every such name a direct link in
# /usr/local/bin, which comes first on the sandbox PATH. smoke.sh fails the build if one is missed.
for l in /usr/bin/*; do
  case "$(readlink "$l" 2>/dev/null)" in
    /etc/alternatives/*) t=$(readlink -f "$l"); n=$(basename "$l")
      if [ -e "$t" ] && [ ! -e "$BIN/$n" ]; then ln -s "$t" "$BIN/$n"; fi;;
  esac
done
[ -x "$BIN/upx" ] && [ -x "$BIN/lzip" ] || { echo "ERROR: alternatives links for upx/lzip not created" >&2; exit 1; }
# auditd tools live in /usr/sbin, which is not on the sandbox PATH
ln -sf /usr/sbin/ausearch "$BIN/ausearch"; ln -sf /usr/sbin/aureport "$BIN/aureport"

# ---------------------------------------------------------------- .NET 10 runtime + Eric Zimmerman tools
# Runtime tarball: hash from Microsoft's release metadata (10.0.16, 2026-12-08).
dl512 https://builds.dotnet.microsoft.com/dotnet/Runtime/10.0.16/dotnet-runtime-10.0.16-linux-x64.tar.gz \
   b4cd850a1a2e35254220372ee825feca202df3f51d869c14e7b98ea348ee125c3bbc4f6fa41270f73041d3a167cac2010f148aa2e3070c7791eeb75ad706265d dotnet.tgz
mkdir -p /usr/lib/dotnet && tar xzf dotnet.tgz -C /usr/lib/dotnet
# EZ Tools: the download URLs are not versioned. Hashes are of the files served on 2026-12-11
# (builds of 2026-11-20/21, net10.0). A mismatch means upstream released a new build: re-pin.
ez() {  # ez NAME SHA256
  dl "https://download.ericzimmermanstools.com/net10/$1.zip" "$2" "$1.zip"
  mkdir -p "/usr/local/lib/eztools/$1" && unzip -q -o "$1.zip" -d "/usr/local/lib/eztools/$1"
  dll=$(find "/usr/local/lib/eztools/$1" -name "$1.dll" | head -1)
  [ -n "$dll" ] || { echo "ERROR: $1.dll not found in $1.zip" >&2; exit 1; }
  cat > "$BIN/$1" <<EOF
#!/bin/sh
# Eric Zimmerman's $1 on .NET 10. Typical: $1 -f FILE --csv /mnt/data/out   ($1 --help)
# The jail kills memfd_create (seccomp). .NET calls it for W^X double mapping and for the diagnostics IPC:
# with either one left on, the tool hangs forever in the jail (checked in nsjail, 2026-12-11).
# blueteam6: the policy also answers EPERM to sched_setaffinity, which CoreCLR treats as fatal
# ("Failed to create CoreCLR, HRESULT: 0x8007054F" in the jail); the shim reports success instead (blueteam/jailshim.c).
export DOTNET_ROOT=/usr/lib/dotnet DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_gcServer=0 DOTNET_NOLOGO=1 \\
       DOTNET_EnableWriteXorExecute=0 DOTNET_EnableDiagnostics=0 LD_PRELOAD=/usr/lib/blueteam/jailshim.so
exec /usr/lib/dotnet/dotnet "$dll" "\$@"
EOF
  chmod 0755 "$BIN/$1"
}
ez MFTECmd              71449ed16c9c5c048a64f77f53535056fdfa660077be34b1305cce0c58a278c7
ez PECmd                d5a7c0bfb45c854076829bbb11ad73eb68cf977328ffad64b833aeacdcec50ea
ez AmcacheParser        4ef9cbc349f86d9e7931bf009d9095f9fc369b00acdc87b5b8df32133fd79c8f
ez AppCompatCacheParser edd05745d3cb42d628a90ed6c04e2cfdf60df4fbf4ed749c07e6dc7039e647e1
ez SBECmd               b673a601601bb2d39579b104eccaa777b32e7c45f6d4f08aaf76137789b60df2
ez JLECmd               cb36bda2bb2a254b2b886c4a31dfa481fec20ae41a68a5744a9522dedaef54cd
ez LECmd                78bf86bfbf0b6b995c9af703b5a3ecb9ec14b65a1748d9ba69225da3014cf477
ez RECmd                415d9aa9256d57ac5fa227e4e36f9f71fc674f7fbfadc5ce42c896bbd9c2d631
ez RBCmd                556acae3b192bddc4b320245112d3fa1c06492e6e9b23d1391b80347bf26bac5
ez EvtxECmd             8ca41f80c3eefe6170777a2f101c61825514abeb1786d295d5787d51dabfb8fa   # blueteam6 (file served 2026-12-14; 477 maps)
# SrumECmd: REMOVED in blueteam8. It exits before reading input on Linux ("Non-Windows platforms not supported due to
# the need to load ESE specific Windows libraries"): it needs esent.dll. SRUM is read with dissect-sru (pip, dissect).
# Its smoke check uses the public SRUDB.dat test file of dissect.target (same AGPL-3.0 project as the dissect packages
# already in the image), 52 KB gzipped, kept in the image.
dl https://media.githubusercontent.com/media/fox-it/dissect.target/b2dd08cbd16304626b8e54cb7e63319c2fe1250e/tests/_data/plugins/os/windows/sru/SRUDB.dat \
   cabe0aecd27b751e03aed4c226615059736657e2b554b476220d60c8245a7adc SRUDB.dat
mkdir -p "$BT/test" && gzip -9nc SRUDB.dat > "$BT/test/SRUDB.dat.gz"

# ---------------------------------------------------------------- small static binaries
dl https://github.com/mandiant/GoReSym/releases/download/v3.4.1/GoReSym-linux.zip \
   a557124857f95a589f8ce3525119c2d18c7c7fc7c4225c92ff94e3effb38748d goresym.zip
mkdir -p goresym && unzip -q -o goresym.zip -d goresym
install -m0755 "$(find goresym -type f -iname 'GoReSym*' ! -name '*.zip' | head -1)" "$BIN/GoReSym"
# blueteam8: GoReSym 3.4.1 cannot parse Go 1.27 pclntab ("no valid pclntab found") and the repo was archived on
# 2026-12-02, so no fix will come. redress (gore library) supports Go 1.27/1.28. GoReSym stays for older Go.
dl https://github.com/goretk/redress/releases/download/v1.2.108/redress-v1.2.108-linux-amd64.tar.gz \
   c6ac099bbf7a4fa1a0013c57345a033b2ac49e076bddeed21d9b455900aa3661 redress.tgz
mkdir -p redress && tar xzf redress.tgz -C redress && install -m0755 "$(find redress -type f -name redress | head -1)" "$BIN/redress"

dl https://github.com/mandiant/macos-UnifiedLogs/releases/download/v0.7.0/unifiedlog_iterator-v0.7.0-x86_64-unknown-linux-musl.tar.gz \
   c1fea0f142850ac05e0faf66f3d69aca848793bc121e972238fb1927daf31004 ul.tgz
mkdir -p ul && tar xzf ul.tgz -C ul
install -m0755 "$(find ul -type f -name unifiedlog_iterator | head -1)" "$BIN/unifiedlog_iterator"

# DuckDB CLI (blueteam6): the Python module was there, the `duckdb` command was not. Same version as the module.
dl https://github.com/duckdb/duckdb/releases/download/v2.0.1/duckdb-cli-linux-amd64.tar.gz \
   b676268be4d39e4e41a904442c9796c9914e645cc085c7505f048f2c992b5eca duckdb.tgz
mkdir -p duckdb && tar xzf duckdb.tgz -C duckdb && install -m0755 duckdb/duckdb "$BIN/duckdb"

# p0f (blueteam6): Debian puts the binary in /usr/sbin (not on the sandbox PATH) and the fingerprints in /etc/p0f
# (not in the jail): "/etc/p0f/p0f.fp missing".
[ -s /etc/p0f/p0f.fp ] || { echo "ERROR: /etc/p0f/p0f.fp missing after apt install" >&2; exit 1; }
mkdir -p "$BT/p0f" && cp /etc/p0f/p0f.fp "$BT/p0f/p0f.fp"
cat > "$BIN/p0f" <<EOF
#!/bin/sh
# p0f, offline: p0f -r FILE.pcap [-o /mnt/data/p0f.log]   (fingerprints: $BT/p0f/p0f.fp)
exec /usr/sbin/p0f -f $BT/p0f/p0f.fp "\$@"
EOF
chmod 0755 "$BIN/p0f"

# ---------------------------------------------------------------- Trivy (vulnerabilities, SBOM, secrets; DB baked in)
dl https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
   c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 trivy.tgz
mkdir -p trivy && tar xzf trivy.tgz -C trivy && install -m0755 trivy/trivy /usr/local/lib/trivy-real
mkdir -p "$BT/trivy"
if [ "$TRIVY_DB" = 1 ]; then
  /usr/local/lib/trivy-real image --download-db-only --cache-dir "$BT/trivy" --quiet
  [ -s "$BT/trivy/db/trivy.db" ] || { echo "ERROR: trivy DB not downloaded" >&2; exit 1; }
fi
cat > "$BIN/trivy" <<EOF
#!/bin/sh
# Trivy, offline: vulnerability DB baked at image build time ($(date -u +%F)); it is not updated at run time.
# e.g. trivy rootfs /mnt/data/extracted ; trivy fs --scanners secret /mnt/data/repo ; trivy image --input image.tar
export TRIVY_CACHE_DIR=$BT/trivy TRIVY_CACHE_BACKEND=memory TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_JAVA_DB_UPDATE=true \\
       TRIVY_OFFLINE_SCAN=true TRIVY_SKIP_CHECK_UPDATE=true TRIVY_SKIP_VERSION_CHECK=true TRIVY_DISABLE_TELEMETRY=true
exec /usr/local/lib/trivy-real "\$@"
EOF
chmod 0755 "$BIN/trivy"

# ---------------------------------------------------------------- offline reference data (not version-pinned: dated)
# The sandbox cannot look anything up, so bake the lookups in. MANIFEST.txt records what was fetched and when;
# the model must quote that date when it relies on this data.
if [ "$REF_DATA" = 1 ]; then
  R="$BT/ref"; mkdir -p "$R"; ym=$(date -u +%Y-%m)
  ref() {  # ref OUT URL
    curl -fsSL --retry 5 --retry-all-errors -A "curl" -o "$R/$1" "$2" || { echo "ERROR: reference data $1 failed ($2)" >&2; exit 1; }
    [ -s "$R/$1" ] || { echo "ERROR: reference data $1 is empty" >&2; exit 1; }
    printf '%s\t%s\t%s\t%s\n' "$1" "$(date -u +%F)" "$(du -h "$R/$1" | cut -f1)" "$2" >> "$R/MANIFEST.txt"
  }
  printf 'file\tfetched\tsize\tsource\n' > "$R/MANIFEST.txt"
  ref cisa-kev.json            https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  ref epss.csv.gz              https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  ref attack-enterprise.json   https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
  ref lolbas.json              https://lolbas-project.github.io/api/lolbas.json
  ref loldrivers.json          https://www.loldrivers.io/api/drivers.json
  ref hijacklibs.json          https://hijacklibs.net/api/hijacklibs.json
  ref lolrmm.json              https://lolrmm.io/api/rmm_tools.json
  ref gtfobins.tgz             https://codeload.github.com/GTFOBins/GTFOBins.github.io/tar.gz/refs/heads/master
  ref tor-exit-nodes.txt       https://check.torproject.org/torbulkexitlist
  ref public_suffix_list.dat   https://publicsuffix.org/list/public_suffix_list.dat
  ref aws-ip-ranges.json       https://ip-ranges.amazonaws.com/ip-ranges.json
  ref gcp-ip-ranges.json       https://www.gstatic.com/ipranges/cloud.json
  ref dbip-city-lite.mmdb.gz   "https://download.db-ip.com/free/dbip-city-lite-$ym.mmdb.gz"
  ref dbip-asn-lite.mmdb.gz    "https://download.db-ip.com/free/dbip-asn-lite-$ym.mmdb.gz"
  gunzip -f "$R/dbip-city-lite.mmdb.gz" "$R/dbip-asn-lite.mmdb.gz"
  mkdir -p "$R/gtfobins" && tar xzf "$R/gtfobins.tgz" -C "$R/gtfobins" --strip-components=2 --wildcards '*/_gtfobins/*' && rm -f "$R/gtfobins.tgz"
  sed -i -e 's/^dbip-\(city\|asn\)-lite\.mmdb\.gz/dbip-\1-lite.mmdb/' -e 's/^gtfobins\.tgz/gtfobins\//' "$R/MANIFEST.txt"
  # DB-IP Lite is CC BY 4.0: attribution "IP Geolocation by DB-IP" (https://db-ip.com) when results are shown.
  cat > "$BIN/ref-data" <<EOF
#!/bin/sh
# Offline reference data baked into the image: files are in $R
exec cat $R/MANIFEST.txt
EOF
  chmod 0755 "$BIN/ref-data"
fi

# ---------------------------------------------------------------- OpenSSL config + CA bundle under /usr
# Debian's /usr/lib/ssl/{openssl.cnf,cert.pem,certs} are links into /etc/ssl, which the jail does not have (blueteam7:
# `openssl req` "Can't open /usr/lib/ssl/openssl.cnf"; osslsigncode verify "Use the -CAfile option"). Make them real:
# Debian's openssl.cnf (it has no .include) and one CA bundle = Debian's Mozilla bundle + code-signing and
# time-stamping roots, which Mozilla does not carry (Microsoft for Windows binaries, Sectigo for e.g. the EZ Tools).
[ -s /etc/ssl/openssl.cnf ] && ! grep -q '^[[:space:]]*\.include' /etc/ssl/openssl.cnf \
  || { echo "ERROR: /etc/ssl/openssl.cnf missing or uses .include: recheck the copy" >&2; exit 1; }
[ -s /etc/ssl/certs/ca-certificates.crt ] || { echo "ERROR: /etc/ssl/certs/ca-certificates.crt missing (ca-certificates)" >&2; exit 1; }
mkdir -p "$BT/ca"; : > "$BT/ca/codesign-roots.pem"
while read -r sha url; do   # DER certificates, hashes of the files served on 2026-12-16
  dl "$url" "$sha" root.crt && openssl x509 -inform DER -in root.crt >> "$BT/ca/codesign-roots.pem"
done <<'EOF'
885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077 https://www.microsoft.com/pki/certs/MicrosoftRootCert.crt
df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e https://www.microsoft.com/pki/certs/MicRooCerAut_2010-06-23.crt
847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61 https://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt
5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270 https://www.microsoft.com/pkiops/certs/microsoft%20identity%20verification%20root%20certificate%20authority%202020.crt
7e76260ae69a55d3f060b0fd18b2a8c01443c87b60791030c9fa0b0585101a38 http://crt.sectigo.com/SectigoPublicCodeSigningRootR46.crt
4941b001b8a97e961b7817c9d9e960ec4b056bfc915a8c1aabf6ef6b3ac046a5 http://crt.sectigo.com/SectigoPublicTimeStampingRootR46.crt
EOF
[ "$(grep -c 'BEGIN CERTIFICATE' "$BT/ca/codesign-roots.pem")" = 6 ] || { echo "ERROR: code-signing roots incomplete" >&2; exit 1; }
cat /etc/ssl/certs/ca-certificates.crt "$BT/ca/codesign-roots.pem" > "$BT/ca/ca-bundle.crt"
rm -f /usr/lib/ssl/openssl.cnf /usr/lib/ssl/cert.pem /usr/lib/ssl/certs
cp /etc/ssl/openssl.cnf /usr/lib/ssl/openssl.cnf
mkdir -p /usr/lib/ssl/certs
ln -s "$BT/ca/ca-bundle.crt" /usr/lib/ssl/certs/ca-certificates.crt
ln -s certs/ca-certificates.crt /usr/lib/ssl/cert.pem
# osslsigncode verify, offline: -CAfile alone is not enough. Without -TSA-CAfile the timestamp is not checked and the chain
# is checked at today's date, so every signer certificate that has since expired gives "Failed"; and without -ignore-crl
# it fetches the CRL distribution points ("Temporary failure in name resolution") and fails. Checked in the jail 2026-12-16.
cat > "$BIN/osslsigncode" <<EOF
#!/bin/sh
# osslsigncode. verify trusts $BT/ca/ca-bundle.crt (Mozilla + Microsoft + Sectigo roots) unless you give -CAfile /
# -TSA-CAfile, and skips revocation (no network) unless you give -CRLfile / -TSA-CRLfile.
if [ "\$1" = verify ]; then
  shift; ca=; tsa=; crl=
  for a in "\$@"; do case "\$a" in -CAfile) ca=1;; -TSA-CAfile) tsa=1;; -CRLfile|-TSA-CRLfile|-ignore-crl) crl=1;; esac; done
  [ -n "\$crl" ] || set -- -ignore-crl "\$@"
  [ -n "\$tsa" ] || set -- -TSA-CAfile $BT/ca/ca-bundle.crt "\$@"
  [ -n "\$ca" ] || set -- -CAfile $BT/ca/ca-bundle.crt "\$@"
  set -- verify "\$@"
fi
exec /usr/bin/osslsigncode "\$@"
EOF
chmod 0755 "$BIN/osslsigncode"

# ---------------------------------------------------------------- tool index for the model
install -m0644 "$here/TOOLS.md" "$BT/TOOLS.md"
cat > "$BIN/blueteam-tools" <<EOF
#!/bin/sh
exec cat $BT/TOOLS.md
EOF
chmod 0755 "$BIN/blueteam-tools"

# ---------------------------------------------------------------- tidy
chmod -R a+rX "$BT" /usr/local/lib/hayabusa /usr/local/lib/eztools /usr/local/zeek /usr/lib/dotnet
apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/bt
echo "blueteam: tools installed"
