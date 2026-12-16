# Synthetic, benign Windows artefacts for blueteam/smoke.sh (stdlib only). usage: python3 smoke-gen-win.py OUTDIR
# Writes OUTDIR/logs/*.evtx (Sysmon 1, System 7045, Security 4688/4624) and OUTDIR/win/ (a Windows tree: SYSTEM,
# SOFTWARE with a Run key "Updater", NTUSER.DAT, Amcache.hve, a prefetch file, a task XML, the EVTX files).
# Every value is made up; the "programs" named in it are only strings. Adapted from the blueteam7 tool-by-tool test.
import struct, zlib, os, sys, uuid, datetime, shutil

OUT = sys.argv[1]
def P(*a): return os.path.join(OUT, *a)
def mk(path):
    os.makedirs(os.path.dirname(path), exist_ok=True); return path

EPOCH = datetime.datetime(1601, 1, 1)
def ft(dt): return int((dt - EPOCH).total_seconds() * 10**7)
T0 = datetime.datetime(2026, 12, 1, 10, 0, 0)
def T(sec): return ft(T0 + datetime.timedelta(seconds=sec))
def u16s(s): return s.encode('utf-16-le')

# ============================================================ EVTX
def name_hash(s):
    h = 0
    for c in s: h = (h * 65599 + ord(c)) & 0xffffffff
    return h & 0xffff

class Chunk:
    def __init__(self):
        self.b = bytearray(512)   # header filled at end
    def pos(self): return len(self.b)

def bx_name(ch, buf, s):
    # name offset field pointing at an inline name right after it
    off = ch.pos() + len(buf) + 4
    buf += struct.pack('<I', off)
    buf += struct.pack('<IHH', 0, name_hash(s), len(s)) + u16s(s) + b'\0\0'

def bx_text(s): return b'\x05\x01' + struct.pack('<H', len(s)) + u16s(s)
def bx_sub(i, typ, optional=True): return bytes([0x0e]) + struct.pack('<HB', i, typ)

def bx_element(ch, buf, name, attrs, content):
    """attrs: list of (name, valuefn) where valuefn(buf) appends; content: callable(buf) or None"""
    buf += bytes([0x41 if attrs else 0x01]) + struct.pack('<H', 0xffff)
    size_at = len(buf); buf += b'\0\0\0\0'
    bx_name(ch, buf, name)
    if attrs:
        la = len(buf); buf += b'\0\0\0\0'
        for i, (an, av) in enumerate(attrs):
            buf += bytes([0x46 if i < len(attrs) - 1 else 0x06])
            bx_name(ch, buf, an)
            buf += av
        struct.pack_into('<I', buf, la, len(buf) - la - 4)
    if content is None:
        buf += b'\x03'
    else:
        buf += b'\x02'
        content(buf)
        buf += b'\x04'
    sz = len(buf) - size_at - 4
    struct.pack_into('<I', buf, size_at, sz)

# value types
STR, U8, U16, U32, U64, GUIDT, FILETIME, SID, HEX64 = 0x01, 0x04, 0x06, 0x08, 0x0a, 0x0f, 0x11, 0x13, 0x15

def sid_bytes(s):
    p = s.split('-'); rev = int(p[1]); auth = int(p[2]); subs = [int(x) for x in p[3:]]
    return struct.pack('<BB', rev, len(subs)) + auth.to_bytes(6, 'big') + b''.join(struct.pack('<I', x) for x in subs)

def template_body(ch, buf, datanames):
    """System + EventData template. substitution ids: 0 provname 1 guid 2 eid 3 ver 4 level 5 task 6 opcode
    7 keywords 8 time 9 recid 10 pid 11 tid 12 channel 13 computer 14 sid 15.. data"""
    buf += b'\x0f\x01\x01\x00'
    def event(b):
        def system(b):
            bx_element(ch, b, 'Provider', [('Name', bx_sub(0, STR)), ('Guid', bx_sub(1, GUIDT))], None)
            for nm, i, t in [('EventID', 2, U16), ('Version', 3, U8), ('Level', 4, U8), ('Task', 5, U16),
                             ('Opcode', 6, U8), ('Keywords', 7, HEX64)]:
                bx_element(ch, b, nm, [], lambda bb, i=i, t=t: bb.extend(bx_sub(i, t)))
            bx_element(ch, b, 'TimeCreated', [('SystemTime', bx_sub(8, FILETIME))], None)
            bx_element(ch, b, 'EventRecordID', [], lambda bb: bb.extend(bx_sub(9, U64)))
            bx_element(ch, b, 'Correlation', [], None)
            bx_element(ch, b, 'Execution', [('ProcessID', bx_sub(10, U32)), ('ThreadID', bx_sub(11, U32))], None)
            bx_element(ch, b, 'Channel', [], lambda bb: bb.extend(bx_sub(12, STR)))
            bx_element(ch, b, 'Computer', [], lambda bb: bb.extend(bx_sub(13, STR)))
            bx_element(ch, b, 'Security', [('UserID', bx_sub(14, SID))], None)
        bx_element(ch, b, 'System', [], system)
        def edata(b):
            for k, dn in enumerate(datanames):
                bx_element(ch, b, 'Data', [('Name', bx_text(dn))], lambda bb, k=k: bb.extend(bx_sub(15 + k, STR)))
        bx_element(ch, b, 'EventData', [], edata)
    bx_element(ch, buf, 'Event', [('xmlns', bx_text('http://schemas.microsoft.com/win/2004/08/events/event'))], event)
    buf += b'\x00'

def build_evtx(path, events):
    """events: list of dict(provider, guid, eid, channel, data=[(name,value)], level, task)"""
    ch = Chunk(); tmpl = {}
    first = 1
    last_rec_off = 0
    for n, e in enumerate(events):
        recid = first + n
        rec_off = ch.pos(); last_rec_off = rec_off
        buf = bytearray()
        hdr_len = 24
        # binxml starts at rec_off+24; we build with absolute positions => use a proxy chunk position
        class Proxy: pass
        px = Proxy(); px.pos = lambda: rec_off + hdr_len
        buf += b'\x0f\x01\x01\x00'
        key = (e['provider'], e['eid'], tuple(k for k, _ in e['data']))
        buf += b'\x0c\x01'
        if key in tmpl:
            tid, toff = tmpl[key]
            buf += struct.pack('<II', tid, toff)
        else:
            g = uuid.uuid5(uuid.NAMESPACE_DNS, repr(key)).bytes_le
            tid = struct.unpack('<I', g[:4])[0]
            toff = rec_off + hdr_len + len(buf) + 8
            buf += struct.pack('<II', tid, toff)
            buf += struct.pack('<I', 0) + g
            sz_at = len(buf); buf += b'\0\0\0\0'
            body = bytearray()
            # names inside the body need absolute offsets: give a proxy that knows where body starts
            class P2: pass
            p2 = P2(); base = rec_off + hdr_len + len(buf)
            p2.pos = lambda: base
            template_body(p2, body, [k for k, _ in e['data']])
            buf += body
            struct.pack_into('<I', buf, sz_at, len(body))
            tmpl[key] = (tid, toff)
        vals = [(STR, u16s(e['provider'])), (GUIDT, uuid.UUID(e['guid']).bytes_le),
                (U16, struct.pack('<H', e['eid'])), (U8, b'\x05' if e['provider'].endswith('Sysmon') else b'\x00'),
                (U8, struct.pack('<B', e.get('level', 4))), (U16, struct.pack('<H', e.get('task', 0))),
                (U8, b'\x00'), (HEX64, struct.pack('<Q', 0x8000000000000000)),
                (FILETIME, struct.pack('<Q', T(60 * n))), (U64, struct.pack('<Q', recid)),
                (U32, struct.pack('<I', 4321)), (U32, struct.pack('<I', 1234)),
                (STR, u16s(e['channel'])), (STR, u16s('WS-TEST01.lab.local')), (SID, sid_bytes('S-1-5-18'))]
        vals += [(STR, u16s(v)) for _, v in e['data']]
        buf += struct.pack('<I', len(vals))
        for t, v in vals: buf += struct.pack('<HBB', len(v), t, 0)
        for t, v in vals: buf += v
        buf += b'\x00'   # EOF token after the template instance values (libfwevt requires it)
        size = 24 + len(buf) + 4
        ch.b += struct.pack('<IIQQ', 0x00002a2a, size, recid, T(60 * n)) + buf + struct.pack('<I', size)
    free = ch.pos()
    nrec = len(events)
    ch.b += b'\0' * (65536 - free)
    h = ch.b
    struct.pack_into('<8sQQQQIIII', h, 0, b'ElfChnk\0', first, first + nrec - 1, first, first + nrec - 1,
                     128, last_rec_off, free, zlib.crc32(bytes(h[512:free])))
    struct.pack_into('<I', h, 120, 0)
    struct.pack_into('<I', h, 124, zlib.crc32(bytes(h[0:120]) + bytes(h[128:512])))
    fh = bytearray(4096)
    struct.pack_into('<8sQQQIHHHH', fh, 0, b'ElfFile\0', 0, 0, first + nrec, 128, 1, 3, 4096, 1)
    struct.pack_into('<I', fh, 120, 0)
    struct.pack_into('<I', fh, 124, zlib.crc32(bytes(fh[0:120])))
    with open(mk(path), 'wb') as f: f.write(fh + h)

SYSMON = ('Microsoft-Windows-Sysmon', '5770385f-c22a-43e0-bf4c-06f5698ffbd9', 'Microsoft-Windows-Sysmon/Operational')
def sysmon1(img, cmd, parent, pcmd, user='LAB\\alice'):
    return dict(provider=SYSMON[0], guid=SYSMON[1], channel=SYSMON[2], eid=1, task=1, data=[
        ('RuleName', '-'), ('UtcTime', '2026-12-01 10:00:00.000'), ('ProcessGuid', '{11111111-2222-3333-4444-555555555555}'),
        ('ProcessId', '4242'), ('Image', img), ('FileVersion', '-'), ('Description', '-'), ('Product', '-'),
        ('Company', '-'), ('OriginalFileName', os.path.basename(img.replace('\\', '/'))), ('CommandLine', cmd),
        ('CurrentDirectory', 'C:\\Users\\alice\\'), ('User', user), ('LogonGuid', '{11111111-2222-3333-4444-000000000000}'),
        ('LogonId', '0x3e7'), ('TerminalSessionId', '1'), ('IntegrityLevel', 'High'),
        ('Hashes', 'SHA256=0000000000000000000000000000000000000000000000000000000000000000'),
        ('ParentProcessGuid', '{11111111-2222-3333-4444-666666666666}'), ('ParentProcessId', '1000'),
        ('ParentImage', parent), ('ParentCommandLine', pcmd), ('ParentUser', user)])

build_evtx(P('logs', 'Microsoft-Windows-Sysmon%4Operational.evtx'), [
    sysmon1('C:\\Users\\Public\\mimikatz.exe', 'mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" exit',
            'C:\\Windows\\System32\\cmd.exe', 'cmd.exe'),
    sysmon1('C:\\Windows\\System32\\vssadmin.exe', 'vssadmin.exe delete shadows /all /quiet',
            'C:\\Windows\\System32\\cmd.exe', 'cmd.exe /c del.bat'),
])
build_evtx(P('logs', 'System.evtx'), [
    dict(provider='Service Control Manager', guid='555908d1-a6d7-4695-8e1e-26931d2012f4', channel='System', eid=7045,
         data=[('ServiceName', 'EvilSvc'), ('ImagePath', 'C:\\Users\\Public\\evil.exe'), ('ServiceType', 'user mode service'),
               ('StartType', 'auto start'), ('AccountName', 'LocalSystem')]),
])
build_evtx(P('logs', 'Security.evtx'), [
    dict(provider='Microsoft-Windows-Security-Auditing', guid='54849625-5478-4994-a5ba-3e3b0328c30d', channel='Security',
         eid=4688, task=13312, data=[('SubjectUserSid', 'S-1-5-18'), ('SubjectUserName', 'WS-TEST01$'),
         ('SubjectDomainName', 'LAB'), ('SubjectLogonId', '0x3e7'), ('NewProcessId', '0x1a2b'),
         ('NewProcessName', 'C:\\Windows\\System32\\whoami.exe'), ('TokenElevationType', '%%1936'),
         ('ProcessId', '0x1000'), ('CommandLine', 'whoami /all'), ('TargetUserSid', 'S-1-0-0'),
         ('TargetUserName', '-'), ('TargetDomainName', '-'), ('TargetLogonId', '0x0'),
         ('ParentProcessName', 'C:\\Windows\\System32\\cmd.exe'), ('MandatoryLabel', 'S-1-16-12288')]),
    dict(provider='Microsoft-Windows-Security-Auditing', guid='54849625-5478-4994-a5ba-3e3b0328c30d', channel='Security',
         eid=4624, task=12544, data=[('SubjectUserSid', 'S-1-5-18'), ('SubjectUserName', 'WS-TEST01$'),
         ('SubjectDomainName', 'LAB'), ('SubjectLogonId', '0x3e7'), ('TargetUserSid', 'S-1-5-21-1-2-3-1001'),
         ('TargetUserName', 'alice'), ('TargetDomainName', 'LAB'), ('TargetLogonId', '0x123456'), ('LogonType', '10'),
         ('LogonProcessName', 'User32'), ('AuthenticationPackageName', 'Negotiate'), ('WorkstationName', 'WS-TEST01'),
         ('LogonGuid', '{00000000-0000-0000-0000-000000000000}'), ('TransmittedServices', '-'), ('LmPackageName', '-'),
         ('KeyLength', '0'), ('ProcessId', '0x200'), ('ProcessName', 'C:\\Windows\\System32\\svchost.exe'),
         ('IpAddress', '198.51.100.7'), ('IpPort', '0'), ('ImpersonationLevel', '%%1833'), ('RestrictedAdminMode', '-'),
         ('TargetOutboundUserName', '-'), ('TargetOutboundDomainName', '-'), ('VirtualAccount', '%%1843'),
         ('TargetLinkedLogonId', '0x0'), ('ElevatedToken', '%%1842')]),
])

# ============================================================ REGF
SZ, EXPAND_SZ, BINARY, DWORD, MULTI_SZ, QWORD = 1, 2, 3, 4, 7, 11
def regv(t, v):
    if t in (SZ, EXPAND_SZ): return u16s(v) + b'\0\0'
    if t == DWORD: return struct.pack('<I', v)
    if t == QWORD: return struct.pack('<Q', v)
    if t == MULTI_SZ: return b''.join(u16s(x) + b'\0\0' for x in v) + b'\0\0'
    return v

def lh_hash(name):
    h = 0
    for c in name.upper(): h = (h * 37 + ord(c)) & 0xffffffff
    return h

def build_hive(path, tree, rootname='ROOT', fname='\\??\\C:\\Windows\\System32\\config\\X'):
    """tree: {'values': [(name,type,data)], 'keys': {name: tree}}"""
    cells = bytearray(32)  # first hbin header reserved
    def cell(content):
        nonlocal cells
        size = (len(content) + 4 + 7) & ~7
        off = len(cells)
        cells += struct.pack('<i', -size) + content + b'\0' * (size - 4 - len(content))
        return off
    sd = struct.pack('<BBHIIII', 1, 0, 0x8000, 20, 0, 0, 0) + sid_bytes('S-1-5-18')
    sk_off = None
    def write_key(name, node, parent, flags):
        nonlocal sk_off
        nm = name.encode('latin-1')
        nk_off = cell(b'nk' + b'\0' * 74 + nm)   # nk first: the root nk must be the first cell (regipy assumes it)
        if sk_off is None:
            sk_off = len(cells)
            cell(b'sk' + struct.pack('<HIIII', 0, sk_off, sk_off, 1, len(sd)) + sd)
        vals = node.get('values', [])
        voffs = []
        maxvn = maxvd = 0
        for vn, vt, vd in vals:
            raw = regv(vt, vd)
            maxvn = max(maxvn, len(vn)); maxvd = max(maxvd, len(raw))
            if len(raw) <= 4:
                doff = int.from_bytes(raw.ljust(4, b'\0'), 'little'); dsz = len(raw) | 0x80000000
            else:
                doff = cell(raw); dsz = len(raw)
            voffs.append(cell(b'vk' + struct.pack('<HIIIHH', len(vn), dsz, doff, vt, 1 if vn else 0, 0) + vn.encode('latin-1')))
        vlist = cell(b''.join(struct.pack('<I', o) for o in voffs)) if voffs else 0xffffffff
        subs = sorted(node.get('keys', {}).items(), key=lambda kv: kv[0].upper())
        soffs = [(write_key(k, v, nk_off, 0x20), k) for k, v in subs]
        slist = cell(b'lh' + struct.pack('<H', len(soffs)) + b''.join(struct.pack('<II', o, lh_hash(k)) for o, k in soffs)) if soffs else 0xffffffff
        maxsn = max([len(k) * 2 for _, k in soffs] or [0])
        nk = b'nk' + struct.pack('<HQIIIIIIIIIIIIIIIHH', flags, T(0), 0, parent, len(soffs), 0, slist, 0xffffffff,
                                 len(voffs), vlist, sk_off, 0xffffffff, maxsn, 0, maxvn * 2, maxvd, 0, len(nm), 0) + nm
        struct.pack_into('<%ds' % len(nk), cells, nk_off + 4, nk)
        return nk_off
    root = write_key(rootname, tree, 0xffffffff, 0x2c)
    # pad to 4096 multiple with a free cell
    total = (len(cells) + 8 + 4095) & ~4095
    free = total - len(cells)
    cells += struct.pack('<i', free) + b'\0' * (free - 4)
    struct.pack_into('<4sIIQQI', cells, 0, b'hbin', 0, total, 0, T(0), 0)
    base = bytearray(4096)
    fn = u16s(fname[-31:])
    struct.pack_into('<4sIIQIIIIIII', base, 0, b'regf', 1, 1, T(0), 1, 5, 0, 1, root, total, 1)
    base[48:48 + len(fn)] = fn
    x = 0
    for i in range(127): x ^= struct.unpack_from('<I', base, i * 4)[0]
    if x == 0xffffffff: x = 0xfffffffe
    if x == 0: x = 1
    struct.pack_into('<I', base, 508, x)
    with open(mk(path), 'wb') as f: f.write(base + cells)

def K(values=(), **keys): return {'values': list(values), 'keys': keys}
def KK(values=(), keys=None): return {'values': list(values), 'keys': keys or {}}

# AppCompatCache, Windows 10 format
def acc_entry(path, mt):
    p = u16s(path)
    body = struct.pack('<H', len(p)) + p + struct.pack('<QI', mt, 0)
    return b'10ts' + struct.pack('<II', 0x12345678, len(body)) + body
acc = bytearray(0x34); struct.pack_into('<I', acc, 0, 0x34)
for i, pth in enumerate(['C:\\Users\\Public\\evil.exe', 'C:\\Users\\Public\\mimikatz.exe', 'C:\\Windows\\System32\\vssadmin.exe']):
    acc += acc_entry(pth, T(-86400 * (i + 1)))

services = KK(keys={
    'EvilSvc': KK([('ImagePath', EXPAND_SZ, 'C:\\Users\\Public\\evil.exe'), ('Start', DWORD, 2), ('Type', DWORD, 16),
                   ('DisplayName', SZ, 'Evil Updater'), ('ObjectName', SZ, 'LocalSystem'), ('ErrorControl', DWORD, 1)]),
    'Tcpip': KK([('ImagePath', EXPAND_SZ, 'System32\\drivers\\tcpip.sys'), ('Start', DWORD, 0), ('Type', DWORD, 1)],
                {'Parameters': KK([('Hostname', SZ, 'WS-TEST01'), ('Domain', SZ, 'lab.local')],
                                  {'Interfaces': KK(keys={'{3F2504E0-4F89-11D3-9A0C-0305E82C3301}': KK([
                                      ('DhcpIPAddress', SZ, '192.0.2.10'), ('EnableDHCP', DWORD, 1),
                                      ('DhcpDomain', SZ, 'lab.local')])})})}),
})
controlset = KK(keys={
    'Control': KK(keys={
        'ComputerName': KK(keys={'ComputerName': KK([('ComputerName', SZ, 'WS-TEST01')])}),
        'Session Manager': KK(keys={'AppCompatCache': KK([('AppCompatCache', BINARY, bytes(acc))])}),
        'TimeZoneInformation': KK([('TimeZoneKeyName', SZ, 'UTC'), ('Bias', DWORD, 0), ('ActiveTimeBias', DWORD, 0)]),
        'Windows': KK([('ShutdownTime', BINARY, struct.pack('<Q', T(-3600)))]),
    }),
    'Services': services,
})
build_hive(P('win', 'Windows', 'System32', 'config', 'SYSTEM'), KK(keys={
    'Select': KK([('Current', DWORD, 1), ('Default', DWORD, 1), ('LastKnownGood', DWORD, 1), ('Failed', DWORD, 0)]),
    'ControlSet001': controlset,
}), fname='SYSTEM')

build_hive(P('win', 'Windows', 'System32', 'config', 'SOFTWARE'), KK(keys={'Microsoft': KK(keys={
    'Windows NT': KK(keys={'CurrentVersion': KK([
        ('ProductName', SZ, 'Windows 10 Pro'), ('CurrentVersion', SZ, '6.3'), ('CurrentBuild', SZ, '19045'),
        ('CurrentBuildNumber', SZ, '19045'), ('CurrentMajorVersionNumber', DWORD, 10), ('CurrentMinorVersionNumber', DWORD, 0),
        ('UBR', DWORD, 1234), ('DisplayVersion', SZ, '22H2'), ('EditionID', SZ, 'Professional'),
        ('InstallDate', DWORD, 1735689600), ('RegisteredOwner', SZ, 'alice'), ('SystemRoot', SZ, 'C:\\Windows')],
        {'Time Zones': KK(keys={'UTC': KK([('Display', SZ, '(UTC) Coordinated Universal Time'), ('Std', SZ, 'Coordinated Universal Time'),
                                            ('Dlt', SZ, 'Coordinated Universal Time'), ('TZI', BINARY, bytes(44))])}),
         'ProfileList': KK(keys={
            'S-1-5-18': KK([('ProfileImagePath', EXPAND_SZ, '%systemroot%\\system32\\config\\systemprofile')]),
            'S-1-5-21-1-2-3-1001': KK([('ProfileImagePath', EXPAND_SZ, 'C:\\Users\\alice')])}),
         'Winlogon': KK([('Shell', SZ, 'explorer.exe'), ('Userinit', SZ, 'C:\\Windows\\system32\\userinit.exe,')])})}),
    'Windows': KK(keys={'CurrentVersion': KK(keys={
        'Run': KK([('Updater', SZ, 'C:\\Users\\Public\\evil.exe -silent'), ('SecurityHealth', EXPAND_SZ, '%windir%\\system32\\SecurityHealthSystray.exe')]),
        'RunOnce': KK([('Once', SZ, 'cmd.exe /c C:\\Users\\Public\\stage2.bat')])})}),
})}), fname='\\SystemRoot\\System32\\Config\\SOFTWARE')

build_hive(P('win', 'Users', 'alice', 'NTUSER.DAT'), KK(keys={'Software': KK(keys={'Microsoft': KK(keys={
    'Windows': KK(keys={'CurrentVersion': KK(keys={
        'Run': KK([('OneDriveFake', SZ, 'C:\\Users\\alice\\AppData\\Roaming\\upd.exe')]),
        'Explorer': KK(keys={'TypedPaths': KK([('url1', SZ, 'C:\\Users\\Public')]),
                             'RunMRU': KK([('a', SZ, 'cmd /c whoami\\1'), ('MRUList', SZ, 'a')])})})})})}),
    'Environment': KK([('TEMP', EXPAND_SZ, '%USERPROFILE%\\AppData\\Local\\Temp')])}),
    rootname='ROOT', fname='NTUSER.DAT')

# Amcache.hve (Windows 10 layout)
iaf = KK(keys={'0000a1b2c3d4e5f6': KK([
    ('ProgramId', SZ, '0000f519feec486de87ed73cb92d3cac802400000000'), ('FileId', SZ, '0000' + '1' * 40),
    ('LowerCaseLongPath', SZ, 'c:\\users\\public\\evil.exe'), ('LongPathHash', SZ, 'evil.exe|1234567890abcdef'),
    ('Name', SZ, 'evil.exe'), ('OriginalFileName', SZ, 'evil.exe'), ('Publisher', SZ, ''), ('Version', SZ, '1.0.0.0'),
    ('BinFileVersion', SZ, '1.0.0.0'), ('BinaryType', SZ, 'pe32_i386'), ('ProductName', SZ, 'evil'),
    ('ProductVersion', SZ, '1.0.0.0'), ('LinkDate', SZ, '12/01/2026 09:00:00'), ('BinProductVersion', SZ, '1.0.0.0'),
    ('AppxPackageFullName', SZ, ''), ('AppxPackageRelativeId', SZ, ''), ('Size', QWORD, 73802), ('Language', DWORD, 0),
    ('Usn', QWORD, 123456), ('IsOsComponent', DWORD, 0), ('IsPeFile', DWORD, 1)])})
build_hive(P('win', 'Windows', 'appcompat', 'Programs', 'Amcache.hve'), KK(keys={'Root': KK(keys={
    'InventoryApplicationFile': iaf, 'InventoryApplication': KK(), 'InventoryApplicationShortcut': KK(),
    'InventoryDeviceContainer': KK(), 'InventoryDevicePnp': KK(), 'InventoryDriverBinary': KK(),
    'InventoryDriverPackage': KK()})}), rootname='{11517B7C-E79D-4e20-961B-75A811715ADD}', fname='Amcache.hve')

# ============================================================ Prefetch (version 23, uncompressed)
def build_pf(path, exe, phash, files, volpath='\\VOLUME{01d0000000000000-12345678}'):
    fnames = b''; metrics = b''
    for i, fn in enumerate(files):
        off = len(fnames)
        metrics += struct.pack('<IIIIIIQ', 0, 0, 0, off, len(fn), 0x200, 0x0001_0000_0000_0040 + i)
        fnames += u16s(fn) + b'\0\0'
    trace = b''.join(struct.pack('<IIBBH', 0xffffffff, 1, 2, 1, 0xffff) for _ in files)
    # volume
    dev = u16s(volpath) + b'\0\0'
    dirs = ['\\VOLUME{01d0000000000000-12345678}\\WINDOWS', '\\VOLUME{01d0000000000000-12345678}\\USERS\\PUBLIC']
    dstr = b''.join(struct.pack('<H', len(d)) + u16s(d) + b'\0\0' for d in dirs)
    frefs = struct.pack('<IIQ', 3, 1, 0) + struct.pack('<Q', 0x0001_0000_0000_0040)
    vinfo_hdr = 104
    dev_off = vinfo_hdr; fref_off = dev_off + len(dev); dir_off = fref_off + len(frefs)
    vol = struct.pack('<IIQIIIIII', dev_off, len(volpath), T(-86400 * 400), 0x12345678, fref_off, len(frefs), dir_off, len(dirs), 0)
    vol = vol.ljust(vinfo_hdr, b'\0') + dev + frefs + dstr
    metr_off = 84 + 156; trace_off = metr_off + len(metrics); fn_off = trace_off + len(trace)
    vol_off = fn_off + len(fnames); vol_off = (vol_off + 7) & ~7
    total = vol_off + len(vol)
    info = struct.pack('<IIIIIIIII', metr_off, len(files), trace_off, len(files), fn_off, len(fnames), vol_off, 1, len(vol))
    info += b'\0' * 8 + struct.pack('<Q', T(120)) + b'\0' * 16 + struct.pack('<II', 7, 0)
    info = info.ljust(156, b'\0')
    hdr = struct.pack('<I4sII', 23, b'SCCA', 0x11, total) + u16s(exe).ljust(60, b'\0') + struct.pack('<II', phash, 0)
    blob = hdr + info + metrics + trace + fnames
    blob = blob.ljust(vol_off, b'\0') + vol
    assert len(blob) == total
    with open(mk(path), 'wb') as f: f.write(blob)
build_pf(P('win', 'Windows', 'Prefetch', 'MIMIKATZ.EXE-1A2B3C4D.pf'), 'MIMIKATZ.EXE', 0x1A2B3C4D, [
    '\\VOLUME{01d0000000000000-12345678}\\WINDOWS\\SYSTEM32\\NTDLL.DLL',
    '\\VOLUME{01d0000000000000-12345678}\\WINDOWS\\SYSTEM32\\KERNEL32.DLL',
    '\\VOLUME{01d0000000000000-12345678}\\USERS\\PUBLIC\\MIMIKATZ.EXE'])

# ============================================================ scheduled task XML (for dissect tasks)
task = '''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Date>2026-12-01T10:00:00</Date><Author>LAB\\alice</Author><URI>\\EvilTask</URI></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>C:\\Users\\Public\\evil.exe</Command><Arguments>-persist</Arguments></Exec></Actions>
</Task>
'''
with open(mk(P('win', 'Windows', 'System32', 'Tasks', 'EvilTask')), 'wb') as f: f.write(b'\xff\xfe' + task.encode('utf-16-le'))

# copy evtx into the Windows tree too
for fn in os.listdir(P('logs')):
    shutil.copy(P('logs', fn), mk(P('win', 'Windows', 'System32', 'winevt', 'Logs', fn)))
os.makedirs(P('win', 'Users', 'Public'), exist_ok=True)
open(P('win', 'Users', 'Public', 'evil.exe'), 'wb').write(b'MZ' + b'\0' * 62 + b'benign test file')
print('generated OK')
