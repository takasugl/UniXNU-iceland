# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline, immutable OPD2513 Data/VM batches. No block devices or installer.

The caller authenticates the frozen Source independently and validates every
transaction with the native live view before committing or applying it. This
module checks framing, identity, bounds and final NX, not APFS ownership.

Only the caller's external, rollback-resistant head selects a chain. Serialize
writers externally. Advance that head by durable compare-and-swap against the
exact previous value only after commit() returns. Never enumerate files to
discover a head or fall back to initial() on error. encode() detects accidents,
not forgery. Losing or rolling back the external record defeats freshness.
Unaccepted or interrupted candidates are inert and never reused or cleaned up.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
from typing import NamedTuple
import uuid

PAGE = 4096
RECORD = PAGE + 8
FIRST, END = 262400, 78380800  # Main container, disk-relative 4 KiB pages.
MAX_RECORDS, MAX_TOTAL, MAX_BATCHES = 16384, 65536, 64
STEPS = ('created', 'header', 'payload', 'file-sync', 'directory-sync', 'verified')
_ROLES = {'Data': 64, 'VM': 8}
_U64 = (1 << 64)-1
_HEAD = struct.Struct('<8sQQ48s')
# Magic, source, unique attempt, sequence, parent XID, final XID, parent pin,
# volume role and record count. The digest covers header and ordered records.
_FRAME = struct.Struct('<8s48s16sQQQ48sII')


class Source(NamedTuple):
    disk_identity: str
    map_sha384: str
    index_sha384: str
    generation: int
    container: uuid.UUID
    xid: int


class Head(NamedTuple):
    sequence: int
    xid: int
    sha384: str


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _digest(text, length=96):
    return (type(text) is str and len(text) == length and text != '0'*length
            and re.fullmatch('[0-9a-f]+', text))


def initial(source):
    """Bootstrap only for a separately verified new source with no prior head."""
    _require(type(source) is Source and _digest(source.disk_identity, 64)
             and _digest(source.map_sha384) and _digest(source.index_sha384)
             and type(source.generation) is int and 0 < source.generation <= _U64
             and type(source.container) is uuid.UUID and source.container.int
             and type(source.xid) is int and 0 < source.xid < _U64, 'invalid external source')
    identity = struct.pack('<8s32s48s48sQ16sQ', b'ICELJS01', bytes.fromhex(source.disk_identity),
                           bytes.fromhex(source.map_sha384), bytes.fromhex(source.index_sha384),
                           source.generation, source.container.bytes, source.xid)
    return Head(0, source.xid, hashlib.sha384(identity).hexdigest())


def encode(head):
    """Fixed-width serialization for a separately protected external record."""
    _require(type(head) is Head and type(head.sequence) is int and 0 <= head.sequence <= MAX_BATCHES
             and type(head.xid) is int and 0 < head.xid < _U64 and _digest(head.sha384),
             'invalid external head')
    data = _HEAD.pack(b'ICELJH01', head.sequence, head.xid, bytes.fromhex(head.sha384))
    return data + hashlib.sha384(data).digest()


def decode(raw):
    _require(type(raw) is bytes and len(raw) == _HEAD.size+48, 'invalid external record size')
    _, sequence, xid, pin = _HEAD.unpack_from(raw)
    head = Head(sequence, xid, pin.hex())
    _require(encode(head) == raw, 'damaged external record')
    return head


def _checkpoint(source, previous, records):
    _require(type(records) is bytes and 0 < len(records) <= RECORD*MAX_RECORDS
             and not len(records) % RECORD, 'invalid batch length')
    for at in range(0, len(records)-RECORD, RECORD):
        number, = struct.unpack_from('<Q', records, at)
        _require(FIRST < number < END, 'outside main container or early primary NX')
    number, = struct.unpack_from('<Q', records, len(records)-RECORD)
    nx = records[-PAGE:]
    oid, xid, kind, subtype, magic, size, blocks = struct.unpack_from('<QQII4sIQ', nx, 8)
    _require(number == FIRST and (oid, kind, subtype, magic, size, blocks) ==
             (1, 0x80000001, 0, b'NXSB', PAGE, END-FIRST) and nx[72:88] == source.container.bytes
             and previous < xid < _U64 and struct.unpack_from('<Q', nx, 96)[0] == xid+1,
             'invalid final main NX or non-advancing checkpoint')
    a = b = 0
    for word in struct.unpack_from('<1022I', nx, 8):
        a += word
        b += a
    mod = 0xffffffff
    first = mod - (a+b) % mod
    _require(nx[:8] == struct.pack('<II', first, mod - (first+a) % mod), 'damaged main NX')
    return xid


@contextmanager
def _private(directory, write):
    folder = Path(directory)
    top = folder.lstat()
    _require(stat.S_ISDIR(top.st_mode) and stat.S_IMODE(top.st_mode) == 0o700
             and top.st_uid == os.geteuid(), 'expected an owned private directory')
    folder = folder.resolve(strict=True)
    _require(not folder.is_mount() and not any(os.path.lexists(p/'.git') for p in (folder, *folder.parents)),
             'choose a scratch directory outside Git')
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        def check():
            current = os.fstat(fd)
            _require(os.path.samestat(current, top) and os.path.samestat(current, folder.lstat())
                     and current.st_uid == top.st_uid and current.st_mode == top.st_mode,
                     'journal directory replaced')
        check()
        yield fd
        check()
    finally:
        os.close(fd)


def _entry(fd, name):
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        raise ValueError('missing externally accepted batch') from None
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
             and info.st_dev == os.fstat(fd).st_dev and stat.S_IMODE(info.st_mode) == 0o600,
             'expected an owned private journal file')
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size


def _name(head):
    return 'live-' + head.sha384


def _read(fd, head, root, remaining):
    name = _name(head)
    stamp = _entry(fd, name)
    size = stamp[-1] - _FRAME.size
    _require(0 < size <= min(remaining, MAX_RECORDS)*RECORD and not size % RECORD,
             'truncated or excessive history')
    item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    try:
        opened = os.fstat(item)
        _require((opened.st_dev, opened.st_ino) == stamp[:2] and opened.st_size == stamp[-1],
                 'journal entry replaced')
        header = os.pread(item, _FRAME.size, 0)
        records = os.pread(item, size, _FRAME.size)
        _require(len(header) == _FRAME.size and len(records) == size and _entry(fd, name) == stamp,
                 'journal read incomplete or unstable')
    finally:
        os.close(item)
    digest = hashlib.sha384(header)
    digest.update(records)
    _require(digest.hexdigest() == head.sha384, 'batch differs from external expectation')
    magic, source, _, sequence, old, xid, previous, role, count = _FRAME.unpack(header)
    _require(magic == b'ICELJF01' and source.hex() == root.sha384 and sequence == head.sequence
             and root.xid <= old < xid == head.xid and role in _ROLES.values()
             and count*RECORD == size, 'wrong origin, order or journal header')
    return Head(sequence-1, old, previous.hex()), ('Data' if role == 64 else 'VM'), records, stamp


def _chain(fd, source, head, *, replay):
    root = initial(source)
    encode(head)
    total, batches, stamps = 0, [], []
    while head.sequence:
        prior, role, records, stamp = _read(fd, head, root, MAX_TOTAL-total)
        _require(_checkpoint(source, prior.xid, records) == head.xid, 'journal checkpoint mismatch')
        stamps.append((_name(head), stamp))
        total += len(records)//RECORD
        if replay:
            batches.append((role, records))
        del records
        head = prior
        encode(head)
    _require(head == root, 'different initial journal identity')
    return tuple(reversed(batches)), total, stamps


def _stable(fd, stamps):
    for name, stamp in stamps:
        _require(_entry(fd, name) == stamp, 'journal changed during verification')


def recover(directory, source, head):
    """Return all accepted (role, records) in order, or fail without partial output."""
    with _private(directory, False) as fd:
        batches, _, stamps = _chain(fd, source, head, replay=True)
        _stable(fd, stamps)
        return batches


def commit(directory, source, head, role, records, *, progress=None):
    """Persist a validated batch. Returns a candidate for external adoption only."""
    root = initial(source)
    encode(head)
    _require(type(role) is str and role in _ROLES and head.sequence < MAX_BATCHES,
             'unsupported role or sequence limit')
    xid = _checkpoint(source, head.xid, records)
    count = len(records)//RECORD
    event = progress if progress is not None else lambda _: None
    with _private(directory, True) as fd:
        _, total, accepted = _chain(fd, source, head, replay=False)
        _require(total+count <= MAX_TOTAL, 'journal history limit')
        # A fresh nonce gives even an identical retry its own exclusive file.
        # No local pointer, overwrite, truncate, rename or cleanup is needed.
        header = _FRAME.pack(b'ICELJF01', bytes.fromhex(root.sha384), os.urandom(16), head.sequence+1,
                             head.xid, xid, bytes.fromhex(head.sha384), _ROLES[role], count)
        digest = hashlib.sha384(header)
        digest.update(records)
        candidate = Head(head.sequence+1, xid, digest.hexdigest())
        item = os.open(_name(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                       os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            event('created')
            _require(os.write(item, header) == len(header), 'short journal header write')
            event('header')
            _require(os.write(item, records) == len(records), 'short journal payload write')
            event('payload')
            os.fsync(item)
            synced = os.fstat(item)
            stamp = _entry(fd, _name(candidate))
            _require((synced.st_dev, synced.st_ino) == stamp[:2], 'new journal entry replaced')
            event('file-sync')
        finally:
            os.close(item)
        os.fsync(fd)
        event('directory-sync')
        _, observed, stamps = _chain(fd, source, candidate, replay=False)
        _require(observed == total+count and stamps == [(_name(candidate), stamp), *accepted],
                 'journal changed after synchronization')
        event('verified')
        _stable(fd, stamps)
        return candidate
