# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline OPD2513 unified system store for an already verified virtual disk.

Only build() writes, exclusively to a new private regular file outside Git.
An interruption before publication leaves the destination absent. Retry from
the same source. Never reopen a partial file for writing. A completed file
can be checked with verify() against the source and an optional saved report.
The caller validates GPT and APFS and keeps the private workspace quiescent.

Format reference: yzddmr6/onepluspad-2pro-macos v0.16.0, image/system_disk.py
and drivers/common/ramblock/PersistOverlay.h. Geometry is fixed for OPD2513.
"""
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import secrets
import stat
import struct
import zlib

PAGE = 4096
DISK_BYTES, STORE_BYTES = 299 << 30, 300 << 30
PAGES = DISK_BYTES // PAGE
BITMAP_BYTES = ((PAGES + PAGE * 8 - 1) // (PAGE * 8)) * PAGE
PAYLOAD_OFFSET = PAGE + BITMAP_BYTES
TAIL_BYTES = STORE_BYTES - PAYLOAD_OFFSET - DISK_BYTES
ZERO = bytes(PAGE)
ZERO_CHUNK = bytes(4 << 20)
SEED_PREFIX = b'SHNGSEED2' + struct.pack('<Q', DISK_BYTES)
SEED = hashlib.sha256(SEED_PREFIX).digest()


def _check(test, reason):
    if not test:
        raise ValueError(reason)


def store_header(pages, present):
    """Generation one, empty seed, self-contained (1) and system disk (4)."""
    _check(type(pages) is int and pages == PAGES and type(present) is int and 0 <= present <= pages,
           'invalid unified store page count')
    header = bytearray(PAGE)
    struct.pack_into('<8sIIQ32sI', header, 0, b'SHNGDATA', 1, 64, pages, SEED, 1)
    struct.pack_into('<I', header, 60, zlib.crc32(header[:60]))
    struct.pack_into('<8sIIQ', header, 64, b'SHNGEXT1', 5, 0, present)
    struct.pack_into('<I', header, 124, zlib.crc32(header[:60] + header[64:124]))
    return bytes(header)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def _stable(fd, path, before):
    _check(_stamp(os.fstat(fd)) == _stamp(before) == _stamp(path.lstat()),
           'store input or staging file changed')


@contextmanager
def _source(path, size):
    path = Path(path)
    before = path.lstat()
    _check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == size,
           'expected a single regular file of the exact disk size')
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        _stable(fd, path, before)
        yield fd, before
        _stable(fd, path, before)
    finally:
        os.close(fd)


def _read(fd, offset, count):
    data = os.pread(fd, count, offset)
    _check(len(data) == count, 'short store read')
    return data


def _write(fd, offset, data):
    _check(0 <= offset < offset + len(data) <= PAYLOAD_OFFSET + DISK_BYTES, 'outside store data')
    _check(os.pwrite(fd, data, offset) == len(data), 'short store write')


def _extents(fd, begin, end):
    """Page-aligned data ranges. Only SEEK_DATA's ENXIO denotes a trailing hole."""
    cursor = begin
    while cursor < end:
        try:
            start = os.lseek(fd, cursor, os.SEEK_DATA)
        except OSError as error:
            if error.errno == errno.ENXIO:
                return
            raise
        if start >= end:
            return
        hole = os.lseek(fd, start, os.SEEK_HOLE)
        _check(cursor <= start < hole, 'invalid sparse extent')
        stop = min(end, (hole + PAGE - 1) // PAGE * PAGE)
        # Some filesystems claim the entire file is one extent even when
        # sparse. Do not turn a metadata probe into a 299 GiB linear scan.
        _check(stop - start < DISK_BYTES, 'sparse disk with extent support required')
        yield start // PAGE * PAGE, stop
        cursor = stop


def _chunks(fd, begin, end):
    for start, stop in _extents(fd, begin, end):
        for pos in range(start, stop, len(ZERO_CHUNK)):
            data = _read(fd, pos, min(len(ZERO_CHUNK), stop - pos))
            # APFS can return large allocated regions containing only zeros.
            if data != ZERO_CHUNK[:len(data)]:
                yield pos, data


def _scan(fd, base, target=None):
    """Take a physical inventory independently of any existing presence bits."""
    identity = hashlib.sha256(SEED_PREFIX)
    bitmap = bytearray(BITMAP_BYTES)
    present = 0
    for offset, data in _chunks(fd, base, base + DISK_BYTES):
        first = (offset - base) // PAGE
        run = None
        for pos in range(0, len(data), PAGE):
            page = data[pos:pos + PAGE]
            if page == ZERO:
                if run is not None:
                    _write(target, PAYLOAD_OFFSET + offset + run, data[run:pos])
                    run = None
                continue
            if target is not None and run is None:
                run = pos
            number = first + pos // PAGE
            bitmap[number // 8] |= 1 << (number % 8)
            present += 1
            identity.update(struct.pack('<Q', number))
            identity.update(page)
        if run is not None:
            _write(target, PAYLOAD_OFFSET + offset + run, data[run:])
    header = store_header(PAGES, present)
    report = dict(pages=PAGES, present=present, disk_bytes=DISK_BYTES, store_bytes=STORE_BYTES,
                  payload_offset=PAYLOAD_OFFSET, tail_bytes=TAIL_BYTES, seed_identity=SEED.hex(),
                  disk_identity=identity.hexdigest(), bitmap_sha256=hashlib.sha256(bitmap).hexdigest(),
                  metadata_sha256=hashlib.sha256(header + bitmap).hexdigest())
    return bitmap, report


def _check_body(fd, bitmap, report):
    _check(_read(fd, PAGE, BITMAP_BYTES) == bitmap, 'store bitmap differs from source')
    actual, content = _scan(fd, PAYLOAD_OFFSET)
    _check(actual == bitmap and content == report, 'store payload differs from source')
    _check(next(_chunks(fd, PAYLOAD_OFFSET + DISK_BYTES, STORE_BYTES), None) is None,
           'nonzero data in reserved store tail')


def _notify(progress, step):
    if progress is not None:
        progress(step)


def verify(disk, out, *, progress=None, expected=None):
    """Verify header, bitmap, every nonzero page, holes and the entire reserved tail."""
    with _source(disk, DISK_BYTES) as (src, _), _source(out, STORE_BYTES) as (fd, _):
        bitmap, report = _scan(src, 0)
        _notify(progress, 'payload')
        _check(expected is None or report == expected, 'system disk differs from expected report')
        _check(_read(fd, 0, PAGE) == store_header(PAGES, report['present']), 'wrong store header')
        _check_body(fd, bitmap, report)
        _notify(progress, 'verified')
    return report


def read_page(out, page):
    """Read one logical page of a previously verified store using its presence bit."""
    _check(type(page) is int and 0 <= page < PAGES, 'page outside system disk')
    with _source(out, STORE_BYTES) as (fd, _):
        header = _read(fd, 0, PAGE)
        present, = struct.unpack_from('<Q', header, 80)
        _check(header == store_header(PAGES, present), 'wrong store header')
        if not _read(fd, PAGE + page // 8, 1)[0] & (1 << (page % 8)):
            return ZERO
        return _read(fd, PAYLOAD_OFFSET + page * PAGE, PAGE)


def _publish(src, original, disk, folder, name, directory, progress):
    temp = '.iceland-store-' + secrets.token_hex(16)
    fd = os.open(temp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        os.ftruncate(fd, STORE_BYTES)
        bitmap, report = _scan(src, 0, fd)
        _notify(progress, 'payload')
        _write(fd, PAGE, bitmap)
        os.fsync(fd)
        _notify(progress, 'bitmap')
        before = os.fstat(fd)
        _check(before.st_nlink == 1 and before.st_size == STORE_BYTES and _read(fd, 0, PAGE) == ZERO,
               'unexpected uncommitted store')
        _check_body(fd, bitmap, report)
        _notify(progress, 'verified')
        _stable(src, disk, original)
        _stable(fd, folder / temp, before)
        header = store_header(PAGES, report['present'])
        _write(fd, 0, header)
        os.fsync(fd)
        committed = os.fstat(fd)
        _check(_read(fd, 0, PAYLOAD_OFFSET) == header + bitmap, 'store commit readback failed')
        _notify(progress, 'committed')
        _stable(src, disk, original)
        _stable(fd, folder / temp, committed)
        # Atomic and exclusive even if another process created the destination
        # after our initial check. A rename could silently replace its file.
        os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    finally:
        try:
            item = os.stat(temp, dir_fd=directory, follow_symlinks=False)
            if os.path.samestat(item, os.fstat(fd)):
                os.unlink(temp, dir_fd=directory)
        finally:
            os.close(fd)
    os.fsync(directory)
    return report


def build(disk, out, *, progress=None):
    """Create a private sparse file. Progress callbacks may abort before publication."""
    _check(PAGES == 78381056 and TAIL_BYTES >= 712 << 20, 'wrong OPD2513 geometry')
    disk, out = Path(disk), Path(out)
    folder = out.parent.resolve(strict=True)
    _check(out.name not in ('', '.', '..', '.git') and not out.parent.is_symlink()
           and not any(os.path.lexists(path / '.git') for path in (folder, *folder.parents)),
           'choose a new private output outside Git')
    if os.path.lexists(folder / out.name):
        raise FileExistsError(out.name)
    with _source(disk, DISK_BYTES) as (src, original):
        directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            return _publish(src, original, disk, folder, out.name, directory, progress)
        finally:
            os.close(directory)
