#!/bin/sh
# Runs smoke.sh INSIDE nsjail the way a deployed runner runs code: the argument list (seccomp policy, uid/gid maps,
# mounts, rlimits, spec-guard) comes from the shipped /sandbox_api/src/nsjail.ts buildArgs(), with the shipped
# sandbox.cfg. Only /usr, /pkgs, /tmp (noexec tmpfs), a masked /proc, /dev/{null,urandom,zero} and
# /etc/{hosts,passwd,group}; no network; uid 65534.
#
# History, so nobody simplifies this again:
#  - 2026-12-11: a plain chroot of the root disk passed 54/54 while in the jail the .NET tools hung (memfd_create),
#    capa/FLOSS/john/tcpflow failed (no passwd entry) and upx was missing (/etc/alternatives).
#  - 2026-12-12: this test with a SHORT seccomp policy passed 54/54 while in a real deployment every .NET tool, Zeek, scapy.all,
#    ja4plus and velociraptor failed: the real policy denies sched_setaffinity, socketpair, every socket() and
#    kills bpf. So the policy is now taken from nsjail.ts itself. (Velociraptor was dropped rather than touch the policy.)
#
# build.sh starts this in a --privileged container of the rootfs stage image (root disk tree in /sandbox-rootfs),
# with smoke.sh mounted at /smoke.sh and its input generator at /smoke-gen-win.py (blueteam8). The root disk becomes /
# by pivot_root: a chroot cannot create user namespaces.
# Differences from a real deployment that remain: no cgroup limits (memory, pids), file-size and process rlimits set to the
# deployed values by hand (a deployment sets them by environment), a long time limit, and no krun microVM around the jail.
set -e
R=${1:-/sandbox-rootfs}
mount --make-rprivate /
mkdir -p /r && mount --rbind "$R" /r
mount -t proc proc /r/proc; mount --rbind /dev /r/dev; mount -t tmpfs tmpfs /r/tmp
mkdir -p /r/tmp/jd && cp /smoke.sh /smoke-gen-win.py /r/tmp/jd/ && chmod -R 777 /r/tmp/jd
PKG=$(ls -d /r/pkgs/python/* | head -1 | sed 's#^/r##')
cat > /r/tmp/jail.ts <<TS
import { buildArgs } from '/sandbox_api/src/nsjail';
const a: string[] = buildArgs({ logPath: '/tmp/nsjail.log', pkgdir: '$PKG', timeout: 1500000, memoryLimit: -1,
  envVars: { PATH: '$PKG/bin:/usr/local/bin:/usr/bin:/bin' }, command: ['/bin/bash', '/mnt/data/smoke.sh'],
  identity: { slot: 0, uid: 65534, gid: 65534, perJobUid: false } } as any);
const set = (k: string, v: string) => { const i = a.indexOf(k); if (i < 0) throw new Error('nsjail arg missing: ' + k); a[i + 1] = v; };
set('--rlimit_fsize', '6144'); set('--rlimit_nproc', '512');
const cg = a.indexOf('--use_cgroupv2'); if (cg >= 0) a.splice(cg, 1);
const pol = a[a.indexOf('--seccomp_string') + 1];
for (const must of ['sched_setaffinity', 'socketpair', 'socket(domain) { domain != AF_VSOCK }', 'memfd_create', 'bpf'])
  if (!pol.includes(must)) throw new Error('seccomp policy from nsjail.ts no longer mentions ' + must + ': recheck jail-test.sh');
const d = a.indexOf('--');
const full = [...a.slice(0, d), '-B', '/tmp/jd:/mnt/data', '--cgroup_mem_max', '0', '--cgroup_pids_max', '0',
  '--cgroup_mem_swap_max', '-1', ...a.slice(d)];
console.log('== jail: nsjail args from nsjail.ts (' + full.length + '), policy ' + pol.split('\n').length + ' lines');
const r = Bun.spawnSync(['/usr/sbin/nsjail', ...full], { stdout: 'inherit', stderr: 'inherit' });
process.exit(r.exitCode ?? 1);
TS
cd /r && pivot_root . mnt && cd /sandbox_api
rc=0
bun run /tmp/jail.ts || rc=$?
[ "$rc" = 0 ] || { echo "== jail rc=$rc"; grep -v '^\[I\]' /tmp/nsjail.log 2>/dev/null | tail -8; }
exit $rc
