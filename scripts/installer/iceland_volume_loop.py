# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bounded ext4 scratch for an explicitly authorized first installation.

The caller holds a fresh, exclusive O_EXCL|O_RDWR unixnu partition open until
after teardown. Linux may clear O_EXCL in F_GETFL. authorize(fd,session,backup)
must independently verify its own exclusive handle, the original owner, the
live transaction, explicit consent, complete checked backup and prior clearing
of this scratch range. A digest, blank media or a loop alone grants nothing.

All offsets below are relative to the partition. There is no disk erase,
resume, activation or CLI. Staging may run inside the context. Publishing
requires successful exit, independent verification and cache_detached().
"""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess as sp
import tempfile
from threading import Lock
import uuid

import iceland_fresh as fresh
import iceland_local as local
import iceland_probe as probe
import iceland_stock_gpt as gpt
from iceland_layout import BLOCK, MACOS_BYTES, MACOS_FIRST, MACOS_LAST, USER_FIRST, partition, require
from iceland_volume_mount import _namespace

OFFSET = 64 << 30
LENGTH = 64 << 30
CONFIGURE, STATUS, AUTOCLEAR = 0x4C0A, 0x4C05, 4
INFO = struct.Struct('<5Q4I176x')
SYS, DEV = Path('/sys/class/block'), Path('/dev')
# Linux arm64, F_LINUX_SPECIFIC_BASE + 3. Missing support fails closed.
FD_QUERY = getattr(fcntl, 'F_DUPFD_QUERY', 1027)
_lock = Lock()
_active = None


def _geometry(fd, size):
    require(struct.unpack('<Q', fcntl.ioctl(fd, 0x80081272, bytes(8)))[0] == size
            and struct.unpack('<I', fcntl.ioctl(fd, 0x1268, bytes(4)))[0] == BLOCK,
            'unexpected device size or sector size')


def _same(fd, held):
    require(fcntl.fcntl(fd, FD_QUERY, held) == 1, 'exclusive file description changed')


def _number(node):
    return os.makedev(*map(int, (node / 'dev').read_text().split(':')))


def _mountinfo():
    return [line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines()]


def _key(dev):
    return f'{os.major(dev)}:{os.minor(dev)}'


def _fd(fd):
    require(type(fd) is int and fd >= 3, 'expected an open partition descriptor')
    info = os.fstat(fd)
    require(stat.S_ISBLK(info.st_mode) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDWR
            and not os.get_inheritable(fd), 'invalid writable partition handle')
    dev = info.st_rdev
    part = (Path('/sys/dev/block') / _key(dev)).resolve(strict=True)
    disk = part.parent
    require(re.fullmatch('sd[a-z]+', disk.name) and part.name == disk.name+'16'
            and any('ufs' in name.lower() for name in disk.parts)
            and _number(part) == dev and (DEV / part.name).lstat().st_rdev == dev
            and 'PARTNAME=unixnu' in (part / 'uevent').read_text().splitlines()
            and int((part / 'partition').read_text()) == 16
            and int((part / 'start').read_text()) * 512 == MACOS_FIRST * BLOCK
            and probe._capacity(disk) == gpt.DISK_BYTES and probe._capacity(part) == MACOS_BYTES
            and int((disk / 'queue/logical_block_size').read_text()) == BLOCK
            and int((disk / 'removable').read_text()) == 0, 'only the 300 GiB OPD2513 unixnu partition is supported')
    _geometry(fd, MACOS_BYTES)
    devices = dev, _number(disk)
    mounted = {line[2] for line in _mountinfo()}
    require(not any(_key(n) in mounted for n in devices)
            and not any((part / 'holders').iterdir()) and not any((disk / 'holders').iterdir()),
            'partition or parent disk in use')
    return devices


def _armed():
    # Incompatible with both the older Android erase workflow and offline labs.
    flag = fresh.FLAG
    return (os.geteuid() == 0 and fresh.center.operator_enabled() and flag.is_file()
            and not flag.is_symlink() and flag.read_bytes() == b'OPD2513-unified-v1')


def _target(fd, session):
    identity = probe._identity()
    require(_armed() and identity['boot_session'] == session and identity['model'] == 'OPD2513'
            and identity['slot'] == 'b' and identity['boot_environment'] == 'uboot-ram'
            and [s for s in Path('/proc/cmdline').read_text().split() if s.startswith('ice.abl_unlocked=')]
            == ['ice.abl_unlocked=1'], 'not a first-install session')
    dev, parent = _fd(fd)
    parts = probe._devices()
    disk, boot = parts['unixnu'].parent, parts['boot_b'].parent
    require(dev == _number(parts['unixnu']) and parent == _number(disk), 'wrong partition handle')
    table = probe._disk(probe._block(disk, 0, gpt.PRIMARY_BYTES),
                        probe._block(disk, gpt.BACKUP_OFFSET, gpt.BACKUP_BYTES))
    probe._check_mapping(table, parts, ('userdata', 'unixnu'))
    user, mac = partition(table, 'userdata'), partition(table, 'unixnu')
    require(user['index'] == 15 and user['start'] == USER_FIRST and user['end']+1 == MACOS_FIRST
            and mac['index'] == 16 and mac['start'] == MACOS_FIRST and mac['end'] == MACOS_LAST
            and not mac['flags'] and table.table[15*128:15*128+16] == gpt.LINUX_DATA,
            'unexpected userdata or unixnu GPT mapping')
    slots = probe.read_gpt(lambda i, n: probe._block(boot, i*BLOCK, n*BLOCK), BLOCK, probe._capacity(boot)//BLOCK)
    probe._check_mapping(slots, parts, ('boot_a', 'boot_b'))
    a, b = partition(slots, 'boot_a'), partition(slots, 'boot_b')
    require(b['start'] == 379830 and fresh._match_flags(a['flags'], b['flags'])
            and all(probe._capacity(parts[k]) == probe.BOOT_BYTES for k in ('boot_a', 'boot_b')),
            'unconfirmed stock B slot')
    return dev, probe.digest(table.primary + table.backup + slots.primary + slots.backup)


def _status(fd):
    return INFO.unpack(fcntl.ioctl(fd, STATUS, bytes(INFO.size)))


def _aliases(devices):
    # Check the kernel backing rdev, not a pathname or a label. Include any
    # loop on the parent LUN to refuse overlapping whole-device aliases.
    aliases = []
    for node in SYS.iterdir():
        if not re.fullmatch('loop[0-9]+', node.name):
            continue
        if not (node / 'loop').is_dir() and int((node / 'size').read_text()) == 0:
            continue
        dev = _number(node)
        fd = os.open(DEV / node.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            require(stat.S_ISBLK(info.st_mode) and info.st_rdev == dev and os.major(dev) == 7,
                    'loop device changed')
            if _status(fd)[2] in devices:
                aliases.append(dev)
        finally:
            os.close(fd)
    return aliases


def _blank(fd):
    # Only negative evidence. The owner must already have cleared and verified
    # this unpublished scratch space. Never repair or mount unknown metadata.
    for off in (0, OFFSET, OFFSET + LENGTH - BLOCK):
        require(os.pread(fd, BLOCK, off) == bytes(BLOCK), 'published, unknown or short scratch extent')


def _verify_empty(fd, guard):
    # The last installation could have stopped after a partial format.
    # Inspect the entire authorized interval without trying to reclaim it.
    window = 2 << 20
    empty = bytes(window)
    for index, pos in enumerate(range(OFFSET, OFFSET+LENGTH, window)):
        if index % 64 == 0:
            guard()
        size = min(window, OFFSET+LENGTH-pos)
        require(os.pread(fd,size,pos) == empty[:size], 'unverified scratch contents')
    guard()


def _check_loop(loop, held, dev):
    source = os.fstat(held)
    require(stat.S_ISBLK(source.st_mode) and _status(loop) == (
        source.st_dev, source.st_ino, source.st_rdev, OFFSET, LENGTH, os.minor(dev), 0, 0, AUTOCLEAR),
        'scratch loop binding changed')
    _geometry(loop, LENGTH)


def _configure(loop, held, dev):
    info = INFO.pack(0, 0, 0, OFFSET, LENGTH, 0, 0, 0, AUTOCLEAR)
    fcntl.ioctl(loop, CONFIGURE, struct.pack('<II', held, BLOCK) + info + bytes(64))
    _check_loop(loop, held, dev)


@contextmanager
def _loop(held):
    path, dev = local._unused()
    require(path == DEV / f'loop{os.minor(dev)}' and os.major(dev) == 7, 'unexpected loop device')
    loop = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(loop)
        require(stat.S_ISBLK(info.st_mode) and info.st_rdev == dev, 'loop node changed')
        _configure(loop, held, dev)
        yield loop, dev
    finally:
        os.close(loop)
        node = SYS / path.name
        require(_number(node) == dev and not (node / 'loop').exists() and int((node / 'size').read_text()) == 0
                and not any(row[2] == _key(dev) for row in _mountinfo()), 'loop failed to detach')


def _superblock(fd, volume):
    sb = os.pread(fd, 1024, 1024)
    require(len(sb) == 1024 and sb[56:58] == b'\x53\xef' and sb[104:120] == volume.bytes
            and struct.unpack_from('<I', sb, 4)[0] == LENGTH//BLOCK and not any(sb[336:340])
            and struct.unpack_from('<I', sb, 24)[0] == 2 and struct.unpack_from('<I', sb, 92)[0] & 4
            and not any(sb[208:224]) and struct.unpack_from('<II', sb, 224) == (8, 0),
            'wrong scratch filesystem or external journal')


def _run(argv, *, fd=None, timeout=60):
    sp.run(argv, pass_fds=() if fd is None else (fd,), stdin=sp.DEVNULL, capture_output=True,
           check=True, timeout=timeout, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})


def _format(loop, volume):
    _run([local.MKFS, '-q', '-F', '-t', 'ext4', '-b', str(BLOCK), '-m', '0', '-i', '262144',
          '-U', str(volume), '-E', 'nodiscard', f'/proc/self/fd/{loop}', str(LENGTH//BLOCK)],
         fd=loop, timeout=600)
    os.fsync(loop)
    _superblock(loop, volume)


def _mounted(path, dev):
    rows = [row for row in _mountinfo() if row[2] == _key(dev) or row[4] == str(path)]
    if len(rows) != 1:
        return False
    row = rows[0]
    return (row[2:5] == [_key(dev), '/', str(path)] and row[row.index('-')+1] == 'ext4'
            and {'rw', 'nodev', 'nosuid', 'noexec'} <= set(row[5].split(',')))


def _is_private(path, dev):
    info = path.lstat()
    return (stat.S_ISDIR(info.st_mode) and info.st_dev == dev and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == 0o700 and path.is_mount())


@contextmanager
def _mount(loop, dev):
    path = Path(tempfile.mkdtemp(prefix='ice-unified-', dir='/run'))
    before = path.lstat()
    try:
        _run([local.MOUNT, '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec,noatime',
              f'/proc/self/fd/{loop}', path], fd=loop)
        require(_mounted(path, dev) and path.lstat().st_dev == dev, 'unexpected scratch mount')
        path.chmod(0o700)
        require(_is_private(path, dev), 'unsafe private mount')
        yield path
    finally:
        # A mount process can fail after the kernel installed its mount.
        if path.is_mount():
            require(path.lstat().st_dev == dev and not path.is_symlink(), 'scratch mount replaced')
            _run([local.UMOUNT, path], timeout=120)
        require(not path.is_mount() and os.path.samestat(before, path.lstat())
                and not any(row[4] == str(path) or row[2] == _key(dev) for row in _mountinfo()),
                'scratch mount still active')
        path.rmdir()


def cache_mounted(fd, path):
    """Read-only attestation of this process's active lease, not permission."""
    active = _active
    if active is None:
        return False
    owner, held, loop, dev, root, volume, pid = active
    try:
        if (os.getpid() != pid or fd != owner or Path(path) != root
                or not _is_private(root, dev) or not _mounted(root, dev)):
            return False
        _same(fd, held)
        _check_loop(loop, held, dev)
        _superblock(loop, volume)
        return _active is active and _aliases(_fd(fd)) == [dev]
    except (ValueError, OSError, IndexError, TypeError, struct.error):
        return False


def cache_detached(fd):
    """Require a matching partition with no active cache or backing loops."""
    try:
        return not _lock.locked() and not _aliases(_fd(fd))
    except (ValueError, OSError, IndexError, TypeError, struct.error):
        return False


def _preflight():
    _namespace()
    local.preflight()
    require(len(list(local.free_loops())) >= 4, 'insufficient free loop devices')


@contextmanager
def workspace(fd, *, session, backup, authorize):
    """Only after independent owner checks. The caller retains its fd."""
    global _active
    require(type(session) is str and str(uuid.UUID(session)) == session and uuid.UUID(session).int
            and type(backup) is str and re.fullmatch('[0-9a-f]{64}', backup) and int(backup, 16)
            and callable(authorize) and type(fd) is int and fd >= 3, 'missing first-install evidence')
    require(_lock.acquire(blocking=False), 'workspace already active')
    try:
        _preflight()
        held = os.dup(fd)
        try:
            target = _target(held, session)

            def guard():
                _same(fd, held)
                require(authorize(fd, session, backup) is True, 'fresh installation not authorized')
                _same(fd, held)
                require(_target(held, session) == target, 'partition or boot environment changed')

            guard()
            require(not _aliases(_fd(held)), 'existing scratch loop')
            _blank(held)
            _verify_empty(held,guard)
            volume = uuid.UUID(bytes=hashlib.sha256(
                session.encode() + bytes.fromhex(backup) + os.urandom(32)).digest()[:16], version=4)
            with _loop(held) as (loop, dev):
                guard()
                _check_loop(loop, held, dev)
                require(_aliases(_fd(held)) == [dev], 'unexpected loop alias')
                _blank(held)
                _format(loop, volume)
                guard()
                _check_loop(loop, held, dev)
                with _mount(loop, dev) as path:
                    _active = (fd, held, loop, dev, path, volume, os.getpid())
                    try:
                        require(cache_mounted(fd, path), 'unverified scratch mount')
                        yield path
                        guard()
                        require(cache_mounted(fd, path), 'changed scratch mount')
                    finally:
                        _active = None
            os.fsync(held)
            guard()
            require(not _aliases(_fd(held)), 'cache loop leaked')
        finally:
            os.close(held)
    finally:
        _lock.release()
