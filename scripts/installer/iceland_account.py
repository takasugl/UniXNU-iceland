# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the private OPD2513 account overlay inside the Linux first installer.

Only the OS window of ROOT.img is attached, read-only. The only writable APFS
store is a new sparse file in the transaction's private ext4 workspace. APFS
mounts stay in a disposable mount namespace. No device path or account comes
from the command line. No password is sent to a subprocess or stored on disk.
"""
from contextlib import contextmanager
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid

import iceland_clean as clean
import iceland_layout as layout
import iceland_local as local
import iceland_fresh as fresh
from iceland_layout import require

MODULE = Path('/lib/modules/apfs.ko')
MKAPFS = '/opt/iceland/bin/mkapfs'
APFSCK = '/opt/iceland/bin/apfsck'
APFSPROGS_COMMIT = b'1bd1c1c2'
# linux-apfs-rw-archive-flags.patch exposes only SF_RESTRICTED, SF_NOUNLINK,
# UF_HIDDEN, UF_DATAVAULT and UF_NODUMP, never layout or compression flags.
ARCHIVE_ATTR = 'trusted.apfs.archive_flags'
ARCHIVE_MASK = 0x00080000 | 0x00100000 | 0x00008000 | 0x00000080 | 0x00000001
UNSHARE = '/usr/bin/unshare'
TEMPLATE = 'System/Library/Templates/Data'
DEFAULT = 'private/var/db/dslocal/nodes/Default'
GLOBAL = 'Library/Preferences/.GlobalPreferences.plist'
KEEP = ('private/', 'Users/', 'Library/Preferences/', 'Library/Keychains/')
BUNDLES = ('Library/Apple', 'Library/Application Support/Apple', 'Library/Documentation', 'Library/WebServer')
# UniXNU scripts/make-macos-data-seed.py, 26C5035r.
SKIP = ('Accessibility AdditionalPrivacySettings Appearance AppleID AppStore Biometric Diagnostics '
        'DisplayTone EnableLockdownMode FileVault iCloudDiagnostics iCloudStorage Intelligence Location '
        'OSShowcase Privacy Restore Safety ScreenTime Siri SoftwareUpdate TermsOfAddress TextSize '
        'TOS TouchIDPrompt UnlockWithWatch Wallpaper Welcome').split()
RESERVED = ('root daemon nobody shared amavisd appowner appserver atsserver calendar clamav cyrusimap devdocs '
            'eppc ftp jabber lp mailman mcxalr mysql postfix qtss sandbox securityagent spotlight sshd '
            'teamsserver tokend unknown windowserver www').split()


def validate(username, password, region):
    require(isinstance(username, str) and re.fullmatch('[a-z][a-z0-9_-]{0,31}', username),
            '账户名须以小写字母开头，仅限 1 至 32 位小写字母、数字、下划线或短横线')
    require(username not in RESERVED, '此账户名已由系统保留')
    require(isinstance(password, str) and password and not re.search('[\x00\r\n\ud800-\udfff]', password),
            '请设置非空密码，不可包含换行或无效字符')
    require(region in ('zh_CN', 'en_US'), '不支持的地区')


def _record(name, password):
    salt, rounds = os.urandom(32), 100000
    entropy = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, rounds, 128)
    shadow = plistlib.dumps({'SALTED-SHA512-PBKDF2': dict(entropy=entropy, iterations=rounds, salt=salt)},
                            fmt=plistlib.FMT_BINARY)
    return dict(name=[name], realname=['Admin' if name == 'admin' else name], uid=['501'], gid=['20'],
                home=['/Users/' + name], shell=['/bin/zsh'], generateduid=[str(uuid.uuid4()).upper()],
                passwd=['********'], authentication_authority=[';ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>'],
                ShadowHashData=[shadow], _writers_passwd=[name], _writers_realname=[name], _writers_hint=[name])


def _path(root, relative, *, mkdir=False):
    """Never traverse an absolute path, parent component or symlink in an image."""
    path = root
    require(not Path(relative).is_absolute(), 'absolute template path')
    for part in Path(relative).parts:
        require(part not in ('..', '/'), 'invalid template path')
        path /= part
        require(not path.is_symlink(), 'unexpected template symlink')
        if mkdir:
            if not path.exists():
                path.mkdir(mode=0o755)
                path.chmod(0o755)  # the installer runs with umask 077
            require(path.is_dir(), 'expected directory')
    return path


def _archive_flags(path):
    try:
        raw = os.getxattr(path, ARCHIVE_ATTR, follow_symlinks=False)
    except OSError as error:
        if error.errno == errno.ENODATA:
            return None
        raise
    require(len(raw) == 4 and any(raw) and not int.from_bytes(raw, 'little') & ~ARCHIVE_MASK,
            'invalid APFS archive flags')
    return raw


def _restore_flags(path, flags):
    if flags is not None:
        os.setxattr(path, ARCHIVE_ATTR, flags, follow_symlinks=False)
        require(_archive_flags(path) == flags, 'APFS archive flags readback failed')


def _copy(source, dest, *, slim=False, prefix=''):
    """One-pass form of UniXNU's copy then link. Never stage discarded bundle data."""
    for item in source.iterdir():
        target = dest / item.name
        relative = prefix + item.name
        st = item.lstat()
        if stat.S_ISDIR(st.st_mode) and not (slim and relative in BUNDLES):
            child = _path(dest, item.name, mkdir=True)
            _copy(item, child, slim=slim, prefix=relative + '/')
        else:
            if os.path.lexists(target):
                # Localized user templates can replace individual files.
                require(not slim and stat.S_ISREG(target.lstat().st_mode), 'unexpected template collision')
                target.unlink()
            if stat.S_ISLNK(st.st_mode):
                target.symlink_to(os.readlink(item))
            elif slim and (relative in BUNDLES or
                           (stat.S_ISREG(st.st_mode) and not relative.startswith(KEEP))):
                target.symlink_to('/' + TEMPLATE + '/' + relative)
            else:
                require(stat.S_ISREG(st.st_mode), 'unsupported special file in template')
                shutil.copyfile(item, target)
        os.lchown(target, st.st_uid if slim else 501, st.st_gid if slim else 20)
        if not target.is_symlink():
            target.chmod(stat.S_IMODE(st.st_mode))
            _restore_flags(target, _archive_flags(item))


def _read(path):
    obj = plistlib.loads(layout.read_file(path, 4 << 20))
    require(isinstance(obj, dict), 'invalid preference file')
    return obj


def _put(base, relative, value, *, user=False, mode=0o600):
    path = _path(base, relative)
    parent = _path(base, Path(relative).parent, mkdir=True)
    if user:
        # Only newly created home directories need the ownership correction.
        while parent != base:
            os.chown(parent, 501, 20)
            parent = parent.parent
    flags = None
    if path.exists():
        require(stat.S_ISREG(path.lstat().st_mode), 'unexpected account file')
        flags = _archive_flags(path)
        path.unlink()
    data = value if isinstance(value, bytes) else plistlib.dumps(value, fmt=plistlib.FMT_BINARY)
    with path.open('xb') as f:
        require(f.write(data) == len(data), 'short write')
    os.chown(path, 501 if user else 0, 20 if user else 0)
    path.chmod(mode)
    _restore_flags(path, flags)


def _home(template, data, name, region):
    home = _path(data, 'Users/' + name)
    require(not home.exists(), 'existing home')
    _path(data, 'Users', mkdir=True)
    home.mkdir()
    users = _path(template, 'Library/User Template')
    localized = ('zh_CN.lproj', 'zh-Hans.lproj', 'zh.lproj') if region == 'zh_CN' else ('en_US.lproj', 'en.lproj')
    parts = ('Non_localized', next((p for p in localized if _path(users, p).is_dir()), 'English.lproj'))
    for part in parts:
        _copy(_path(users, part), home)
    os.chown(home, 501, 20)
    home.chmod(0o750)
    _put(home, '.skipbuddy', b'', user=True)
    for folder in ('Desktop', 'Documents', 'Downloads', 'Library', 'Movies', 'Music', 'Pictures'):
        child = _path(home, folder, mkdir=True)
        os.chown(child, 501, 20)
        child.chmod(0o700)
    permissions = _path(users, '__permissions.plist')
    if permissions.exists():
        for entry in plistlib.loads(layout.read_file(permissions, 4 << 20)):
            if entry.get('Command') != 'CHMOD':
                continue
            for item in entry.get('Paths', []):
                target = _path(home, item.lstrip('/'))
                if target.exists():
                    target.chmod(int(entry['Argument'], 8))
    return home


def _localize(data, home, region):
    languages = ['zh-Hans-CN', 'en-CN'] if region == 'zh_CN' else ['en-US']
    for base in (data, home):
        prefs = _path(base, GLOBAL)
        values = _read(prefs) if prefs.exists() else {}
        values.update(AppleLocale=region, AppleLanguages=languages)
        _put(base, GLOBAL, values, user=base == home, mode=0o600 if base == home else 0o644)
    if region == 'zh_CN':
        zone = _path(data, 'private/etc', mkdir=True) / 'localtime'
        if os.path.lexists(zone):
            zone.unlink()
        zone.symlink_to('/var/db/timezone/zoneinfo/Asia/Shanghai')
        abc = {'InputSourceKind': 'Keyboard Layout', 'KeyboardLayout ID': 252, 'KeyboardLayout Name': 'ABC'}
        bundle = 'com.apple.inputmethod.SCIM'
        enabled = [abc, {'Bundle ID': bundle, 'InputSourceKind': 'Keyboard Input Method'},
                   {'Bundle ID': bundle, 'Input Mode': bundle + '.ITABC', 'InputSourceKind': 'Input Mode'}]
        _put(home, 'Library/Preferences/com.apple.HIToolbox.plist',
             dict(AppleEnabledInputSources=enabled, AppleSelectedInputSources=[abc],
                  AppleCurrentKeyboardLayoutInputSourceID='com.apple.keylayout.ABC'), user=True)


def _populate(system, data, record, region):
    name, guid = record['name'][0], record['generateduid'][0]
    template = _path(system, TEMPLATE)
    links = _path(system, 'usr/share/firmlinks')
    require(_path(system, 'sbin/launchd').is_file() and links.is_file() and
            _path(template, DEFAULT).is_dir() and not any(data.iterdir()), 'invalid OS or nonempty Data')
    _copy(template, data, slim=True)
    for row in layout.read_file(links, 1 << 20).decode().splitlines():
        if not row.strip() or row.startswith('#'):
            continue
        source, target = row.split('\t')
        if _path(system, source.lstrip('/')).is_dir():
            _path(data, target, mkdir=True)
    for relative in ('private/var/log', 'private/var/run', 'private/var/vm', 'private/var/folders'):
        _path(data, relative, mkdir=True)
    for relative in ('private/var/tmp', 'private/tmp', 'Volumes'):
        _path(data, relative, mkdir=True).chmod(0o1777)
    clean._account_records(data, False)
    for path in _path(data, DEFAULT + '/users').glob('*.plist'):
        entry = _read(path)
        require(name not in entry.get('name', []), 'existing account')
    user = DEFAULT + '/users/' + name + '.plist'
    require(not _path(data, user).exists(), 'existing account file')
    _put(data, user, record)
    for group in ('admin', 'staff'):
        relative = DEFAULT + '/groups/' + group + '.plist'
        entry = _read(_path(data, relative))
        for key, member in (('users', name), ('groupmembers', guid)):
            if member not in entry.setdefault(key, []):
                entry[key].append(member)
        _put(data, relative, entry)
    home = _home(template, data, name, region)
    _localize(data, home, region)
    _put(data, 'Library/Managed Preferences/com.apple.SetupAssistant.managed.plist',
         {'SkipSetupItems': SKIP}, mode=0o644)
    _put(data, 'private/var/db/.AppleSetupDone', b'', mode=0o644)
    clean._account_records(data, True)


def _run(*args, **kwargs):
    if 'input' not in kwargs:
        kwargs['stdin'] = subprocess.DEVNULL
    try:
        return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              check=True, **kwargs).stdout
    except (OSError, subprocess.CalledProcessError):
        raise ValueError('本地 APFS 工具执行失败') from None


def check_tools():
    """Rootfs smoke test. Works unprivileged, with no device nodes."""
    require(MODULE.is_file() and not MODULE.is_symlink() and MODULE.stat().st_size > 0, '缺少 APFS 模块')
    for tool in ('/bin/mount', '/bin/umount', '/bin/insmod', '/bin/true', '/usr/bin/python3'):
        require(Path(tool).is_file() and os.access(tool, os.X_OK), '缺少挂载工具')
    for tool in (UNSHARE, MKAPFS, APFSCK):
        progs = tool in (MKAPFS, APFSCK)
        result = subprocess.run([tool, '-v' if progs else '--version'], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        valid = (result.stdout.strip() == Path(tool).name.encode() + b' ' + APFSPROGS_COMMIT
                 if progs else b'util-linux' in result.stdout)
        require(result.returncode == 0 and valid, '缺少指定版本的 APFS 或 Linux 工具')


def preflight(*, workspace=False):
    """Fail before installation starts if the RAM environment cannot mount APFS."""
    require(sys.platform == 'linux' and fresh.armed() and
            Path('/etc/iceland/online-tools').read_bytes() == b'OPD2513-online-v1', '需要平板首装环境')
    check_tools()
    # The outer ext4 workspace consumes one loop before prepare(). OS and
    # Data need two more, both free at the time of their simultaneous mount.
    required = 2 if workspace else 3
    require(len({dev for _, dev in local.free_loops()}) >= required, '缺少可用的 APFS 临时设备')
    _run(UNSHARE, '--mount', '--propagation', 'private', '/bin/true')
    if not Path('/sys/module/apfs').is_dir():
        _run('/bin/insmod', MODULE)
    require('apfs' in Path('/proc/filesystems').read_text().split(), 'APFS 模块未就绪')


def _await_release(device):
    # AUTOCLEAR may finish on a deferred close, e.g. after a udev probe.
    # Never detach here. A busy node may already belong to another caller.
    binding = local.SYS / device.name / 'loop'
    for _ in range(150):
        if not binding.exists():
            return
        time.sleep(0.02)
    require(not binding.exists(), 'APFS loop still in use')


@contextmanager
def _loop(path, offset, size, *, readonly):
    # Unlike the outer ext4 cache, only a regular file can back these two
    # devices. Retain the configured fd until umount. The kernel automatically
    # drops this binding on final close, including abnormal worker termination.
    source_fd = os.open(path, (os.O_RDONLY if readonly else os.O_RDWR) | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        source = os.fstat(source_fd)
        require(stat.S_ISREG(source.st_mode) and source.st_nlink == 1 and
                0 < size and 0 <= offset <= source.st_size - size and not (offset | size) % layout.BLOCK,
                'bad loop window')
        device, dev = local._unused()
        fd = os.open(device, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            node = os.fstat(fd)
            require(stat.S_ISBLK(node.st_mode) and node.st_rdev == dev and os.major(dev) == 7,
                    'bad loop device')
            flags = local.AUTOCLEAR | int(readonly)  # LO_FLAGS_READ_ONLY = 1
            info = local.INFO.pack(0, 0, 0, offset, size, 0, 0, 0, flags)
            config = struct.pack('<II', source_fd, layout.BLOCK) + info + bytes(64)
            fcntl.ioctl(fd, local.LOOP_CONFIGURE, config)
            actual = local.INFO.unpack(fcntl.ioctl(fd, local.LOOP_GET_STATUS64, bytes(local.INFO.size)))
            require(actual == (source.st_dev, source.st_ino, source.st_rdev, offset, size, int(device.name[4:]),
                               0, 0, flags) and fcntl.ioctl(fd, 0x80081272, bytes(8)) == struct.pack('<Q', size),
                    'APFS loop identity, size or mode changed')
            yield device
            if not readonly:
                # The APFS module dirties block zero as the last volume is
                # unmounted. Flush that block device, then its backing file,
                # while we still hold both verified descriptors. A successful
                # file fsync inside the mounted volume is insufficient.
                os.fsync(fd)
                os.fsync(source_fd)
        finally:
            os.close(fd)
        _await_release(device)
    finally:
        os.close(source_fd)


@contextmanager
def _mount(device, point, *, readonly):
    point.mkdir(exist_ok=True)
    options = ('ro' if readonly else 'readwrite') + ',vol=0,nodev,nosuid,noexec'
    _run('/bin/mount', '-t', 'apfs', '-o', options, device, point)
    try:
        require(point.is_mount() and bool(os.statvfs(point).f_flag & os.ST_RDONLY) == readonly,
                'wrong APFS mount mode')
        yield point
    finally:
        _run('/bin/umount', point)


def _verify_pack(raw, packed):
    """Check every allocated page again. The upstream sparse iterator treats all seek errors as EOF."""
    logical, extents = layout.packed.regions(packed)
    require(logical == layout.DATA_BYTES == raw.stat().st_size, 'wrong APFS store length')
    pages = ((off + i, data[i:i + layout.BLOCK]) for off, data in extents for i in range(0, len(data), layout.BLOCK))
    with raw.open('rb', buffering=0) as f:
        pos = 0
        while pos < logical:
            try:
                start = os.lseek(f.fileno(), pos, os.SEEK_DATA)
            except OSError as error:
                if error.errno == errno.ENXIO:
                    break
                raise
            end = os.lseek(f.fileno(), start, os.SEEK_HOLE)
            require(pos <= start < end <= logical and not (start | end) % layout.BLOCK, 'invalid sparse range')
            f.seek(start)
            for offset in range(start, end, layout.BLOCK):
                page = f.read(layout.BLOCK)
                require(len(page) == layout.BLOCK, 'short sparse read')
                if page != clean.ZERO:
                    require(next(pages, None) == (offset, page), 'packed APFS page mismatch')
            pos = end
    require(next(pages, None) is None, 'unexpected packed APFS data')


def _worker():
    """Run only in the private mount namespace created by prepare()."""
    folder = Path.cwd()
    require(fresh.armed() and folder.parent.is_mount() and folder.parent.parent == Path('/run') and
            folder.name.startswith('.account-') and folder.stat().st_uid == 0 and
            stat.S_IMODE(folder.stat().st_mode) == 0o700 and not any(folder.iterdir()) and
            os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'expected isolated workspace')
    job = plistlib.loads(sys.stdin.buffer.read(16384))
    record, region = job['record'], job['region']
    name = record['name'][0]
    require(re.fullmatch('[a-z][a-z0-9_-]{0,31}', name) and name not in RESERVED and
            region in ('zh_CN', 'en_US'), 'bad account job')
    os.umask(0o077)
    _assemble(folder, record, region)


def _assemble(folder, record, region):
    name = record['name'][0]
    root, raw, packed = folder.parent / 'ROOT.img', folder / 'Data.raw', folder / 'personal.dbr'
    with raw.open('xb') as f:
        f.truncate(layout.DATA_BYTES)
    _run(MKAPFS, '-L', 'Data', '-u', clean.VOLUME_UUID, raw)
    with _loop(root, clean.MIB, clean.WINDOWS[0][2], readonly=True) as osdev, \
            _loop(raw, 0, layout.DATA_BYTES, readonly=False) as datadev:
        with _mount(osdev, folder / 'system', readonly=True) as system, \
                _mount(datadev, folder / 'data', readonly=False) as data:
            _populate(system, data, record, region)
    with _loop(raw, 0, layout.DATA_BYTES, readonly=True) as dev:
        _run(APFSCK, '-c', dev)  # A stale block-zero checkpoint is fatal even on a new volume.
        with _mount(dev, folder / 'data', readonly=True) as data:
            clean._account_records(data, True)
            path = _path(data, DEFAULT + '/users/' + name + '.plist')
            info = path.stat()
            home = _path(data, 'Users/' + name)
            require(_read(path) == record and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 0, 0o600)
                    and (home.stat().st_uid, home.stat().st_gid) == (501, 20)
                    and all(_read(_path(base, GLOBAL))['AppleLocale'] == region for base in (data, home)),
                    'personalized Data readback failed')
    layout.packed.pack(raw, packed)
    _verify_pack(raw, layout.read_file(packed, layout.packed.MAX_INPUT))


def prepare(work: Path, seed: bytes, username: str, password: str, region: str, progress):
    validate(username, password, region)
    preflight(workspace=True)
    clean._unpack(seed)
    # The previous root_blocks pass authenticates the whole transport. Check
    # the exact OS slice and its bounds again before the kernel can mount it.
    clean.verify_root(work / 'ROOT.img')
    progress('正在建立本地管理员和个人数据卷…')
    payload = plistlib.dumps(dict(record=_record(username, password), region=region), fmt=plistlib.FMT_BINARY)
    with tempfile.TemporaryDirectory(prefix='.account-', dir=work) as tmp:
        _run(UNSHARE, '--mount', '--propagation', 'private', '/usr/bin/python3', '-B',
             Path(__file__).resolve(), '--worker', input=payload, cwd=tmp)
        progress('正在核验个人数据卷和初始文件…')
        personal = layout.read_file(Path(tmp) / 'personal.dbr', layout.packed.MAX_INPUT)
        metadata, present, _ = clean.build(seed, clean.root_header(), personal)
        return metadata, present


if __name__ == '__main__':
    if sys.argv[1:] != ['--worker']:
        raise SystemExit('Run through the on-tablet first installer.')
    try:
        _worker()
    except Exception:
        # Account paths, group records and filesystem diagnostics stay private.
        raise SystemExit(1) from None
