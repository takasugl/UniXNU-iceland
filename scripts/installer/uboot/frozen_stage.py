# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 physical placement and interruption rehearsal on an anonymous LUN0.

No destination path or device adapter. The synthetic LUN begins with only
the original GPT and boundary sentinels. The simulated erased region reads
as zero. This does not test an actual erase or authorize a device install.
Never use a historical GPT or the lab signing anchor for real provisioning.
"""
import hashlib
import os
from pathlib import Path
import stat
import struct
import tempfile

import rehearse_frozen_boot as boot
import test_frozen_audit as audit
import iceland_local as local
import iceland_stock_gpt as gpt
import iceland_transaction as tx

fs = boot.fs
store = fs.store
require = boot.require
B = store.PAGE
START = gpt.MACOS_OFFSET
END = START + fs.END
STEPS = ('partitioned', 'first-run', 'payload', 'bitmap', 'readback', 'committed')


class _Interrupt(Exception):
    pass


def _target(fd):
    st = os.fstat(fd)
    require(stat.S_ISREG(st.st_mode) and not st.st_nlink and st.st_size == gpt.DISK_BYTES,
            'expected an anonymous LUN0 fixture')


def _write(fd, offset, data):
    _target(fd)
    require(0 <= offset < offset + len(data) <= gpt.DISK_BYTES and
            not (offset % B or len(data) % B), 'unaligned simulation')
    n = os.pwrite(fd, data, offset)
    require(n == len(data), 'short LUN0 staging write')
    return n


def _guard(fd, sentinels, tables):
    _target(fd)
    for pos, data in sentinels.items():
        require(store._read(fd, pos, B) == data, 'boundary page changed')
    read = lambda at, size: store._read(fd, at, size)
    require(gpt.state(tables, read, **tx.GEOMETRY) == 'converted', 'not the converted GPT')


def _inventory(fd, index, header, committed):
    # Check all physical nonzero bytes, including blocks invisible to the
    # overlay. Missing sparse runs are zero on this anonymous regular file.
    _target(fd)
    require(store._read(fd, START, B) == (header if committed else store.ZERO), 'wrong commit state')
    expected = fs.ENTRY.iter_unpack(memoryview(index)[fs.HEADER.size:])
    cursor = 0
    for first, stop in store._extents(fd, START, END):
        for n in range(max(cursor, (first-START)//fs.CHUNK), (stop-START+fs.CHUNK-1)//fs.CHUNK):
            size = min(fs.CHUNK, fs.END-n*fs.CHUNK)
            data = store._read(fd, START+n*fs.CHUNK, size)
            if n == 0 and not committed:
                data = header + data[B:]
            if data != fs.ZERO[:size]:
                require(next(expected, None) == (n, hashlib.sha384(data).digest()),
                        'readback differs from signed physical inventory')
            cursor = n+1
    require(next(expected, None) is None, 'missing signed physical chunks')


def _place(fd, src, index, header, event):
    _target(fd)
    require(store._read(fd, START, B) == store.ZERO, 'unexpected occupied store')
    # The first payload pages can share a hash chunk with the bitmap.
    # Defer the entire bitmap and the primary store header, even then.
    first = True
    for n, digest in fs.ENTRY.iter_unpack(memoryview(index)[fs.HEADER.size:]):
        at = n*fs.CHUNK
        require(0 <= at < fs.END, 'chunk beyond the logical store')
        data = store._read(src, at, min(fs.CHUNK, fs.END-at))
        require(hashlib.sha384(data).digest() == digest, 'changed source chunk')
        skip = max(0, store.PAYLOAD_OFFSET-at)
        if skip < len(data):
            require(START+at+len(data) <= END, 'write into reserved space')
            _write(fd, START+at+skip, data[skip:])
            if first:
                first = False
                event('first-run')
    require(not first, 'no payload')
    os.fsync(fd)
    event('payload')
    _write(fd, START+B, store._read(src, B, store.BITMAP_BYTES))
    os.fsync(fd)
    event('bitmap')
    _inventory(fd, index, header, False)
    event('readback')
    _write(fd, START, header)
    os.fsync(fd)
    event('committed')


def rehearse(source, raw, proof, tables, scratch, *, interrupt=None, corrupt=None, progress=None):
    """Test a fresh installation, optionally restarting once at a specified phase."""
    source = Path(source)
    scratch = Path(scratch).resolve(strict=True)
    require(not scratch.stat().st_mode & 0o077 and scratch.is_dir() and
            not any(os.path.lexists(p/'.git') for p in (scratch, *scratch.parents)),
            'use a private scratch directory outside Git')
    require(interrupt is None or interrupt in STEPS, 'unknown interrupt')
    require(corrupt is None or (type(corrupt) is int and not corrupt % B and 0 <= corrupt < fs.END),
            'bad fault offset')
    require(START == 45801216*B and gpt.DISK_BYTES == 509725376512 and
            END <= local.ARCHIVE < local.END <= tx.TAIL < tx.PENDING < gpt.BACKUP_OFFSET and
            local.CACHE + local.CACHE_BYTES == START, 'unexpected staging layout')
    tables = dict(tables)
    gpt.validate(tables)
    pin, _ = boot.verify(raw, proof)
    scope = proof.scope
    with store._source(source, store.STORE_BYTES) as (src, stamp):
        require(fs.build(source, pin, scope.generation, scope.container, proof.xid) == proof.index,
                'physical source inventory mismatch')
        audit.run(source, raw, proof.index, scope.container, scope.generation, proof.xid)
        store._stable(src, source, stamp)
        header = store._read(src, 0, B)
        count, = struct.unpack_from('<Q', header, 80)
        require(header == store.store_header(store.PAGES, count), 'wrong frozen store')
        with tempfile.TemporaryFile(dir=scratch) as disk:
            fd = disk.fileno()
            os.ftruncate(fd, gpt.DISK_BYTES)
            _target(fd)
            sentinels = {pos: os.urandom(B) for pos in (gpt.USER_OFFSET, local.CACHE, START-B, END,
                         local.ARCHIVE, tx.TAIL, tx.PENDING, gpt.BACKUP_OFFSET-B)}
            for pos, data in sentinels.items():
                _write(fd, pos, data)
            _write(fd, 0, tables['gpt-primary.before'])
            _write(fd, gpt.BACKUP_OFFSET, tables['gpt-backup.before'])
            os.fsync(fd)
            read = lambda at, size: store._read(fd, at, size)
            require(gpt.state(tables, read, **tx.GEOMETRY) == 'stock', 'unverified initial GPT')
            # This anonymous fixture has no Android filesystem or boot LUN.
            gpt.apply(tables, read, lambda at, data: _write(fd, at, data), lambda: os.fsync(fd),
                      **tx.GEOMETRY, backup_verified=True, erase_userdata=True)
            resumed = seen = None
            injected = False

            def event(phase):
                nonlocal injected
                _guard(fd, sentinels, tables)
                store._stable(src, source, stamp)
                if progress:
                    progress(phase)
                if phase == 'bitmap' and corrupt is not None and not injected:
                    data = read(START+corrupt, B)
                    _write(fd, START+corrupt, bytes([data[0] ^ 1]) + data[1:])
                    injected = True
                if phase == interrupt and not resumed:
                    raise _Interrupt

            try:
                event('partitioned')
                _place(fd, src, proof.index, header, event)
            except _Interrupt:
                resumed = interrupt
                _guard(fd, sentinels, tables)
                state = read(START, B)
                require(state in (header, store.ZERO), 'ambiguous interrupted header')
                seen = state == header
                if not seen:
                    _place(fd, src, proof.index, header, event)
            _inventory(fd, proof.index, header, True)
            _guard(fd, sentinels, tables)
            return dict(layout='converted', installed_xid=proof.xid, present=count,
                        resumed_after=resumed, header_seen_on_interrupt=seen, device_tested=False,
                        boot_authorized=False, device_install_allowed=False)
