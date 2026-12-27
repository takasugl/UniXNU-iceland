# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline System and Preboot replacement rehearsal on an anonymous file.

The two inputs are opened read-only. The temporary delta is discarded even
on interruption. A retry starts from the unchanged input checkpoint. Nothing
here installs a release or determines whether a build is newer than another.
The caller must independently approve the source disk's sparse identity.
"""
from bisect import bisect_right
import hashlib
import os
import re
import struct
import tempfile
import uuid

import iceland_store as store
import iceland_volume as volume
from iceland_layout import require

PAGE = store.PAGE
FIRST = volume.WINDOWS['main'][0] // PAGE
COUNT = volume.WINDOWS['main'][1] // PAGE
BASE = store.PAYLOAD_OFFSET // PAGE + FIRST
STEPS = ('pages', 'bitmap', 'commit', 'copy')


class _Disk:
    """PlainDisk's read interface on an already checked, read-only descriptor."""
    def __init__(self, fd):
        self.fd = fd

    def pages(self, first, count):
        require(0 <= first < first + count <= store.PAGES, 'source outside disk')
        return store._read(self.fd, first * PAGE, count * PAGE)


class _Overlay:
    def __init__(self, original, temp):
        self.original, self.temp = original, temp
        self.changed = bytearray(store.STORE_BYTES // PAGE // 8)

    def read(self, blocks):
        result = {}
        for b in blocks:
            require(0 <= b < BASE + COUNT, 'read outside system store')
            fd = self.temp if self.changed[b // 8] & (1 << (b % 8)) else self.original
            result[b] = store._read(fd, b * PAGE, PAGE)
        return result

    def put(self, block, data):
        store._write(self.temp, block * PAGE, data)
        for b in range(block, block + len(data) // PAGE):
            self.changed[b // 8] |= 1 << (b % 8)


def _inventory(sd, tools, window):
    txn = tools.Transaction(window)
    require(struct.unpack_from('<IQ', txn.sb, 36) == (PAGE, COUNT), 'wrong APFS capacity')
    slots = sd.volumes_of(txn, tools)
    require(all(slots.get(i, (None,))[0] == role for i, (_, role) in enumerate(volume.ROLES['main']))
            and len(set(identity for _, identity in slots.values())) == len(slots)
            and slots[1][1] == volume.DATA and slots[3][1] == volume.IDS['VM'],
            'unsupported APFS roles or volume identifiers')
    for i, _, _, ap in txn.volumes():
        if i in (0, 1):
            group = bytes(ap[tools.APSB_GROUP:tools.APSB_GROUP + 16])
            require(group == uuid.UUID(volume.DATA).bytes and tools.u64(ap, tools.APSB_FEATURES) & 16,
                    'wrong System/Data volume group')
    return txn, slots


def _source(sd, disk):
    for offset, data in sd.gpt(store.DISK_BYTES):
        require(store._read(disk.fd, offset, len(data)) == data, 'source GPT mismatch')
    window = sd.DiskWindow(disk, FIRST)
    txn, slots = _inventory(sd, sd.volume_tools(), window)
    require(txn.sb == window.read([0])[0], 'source checkpoint not complete')
    return txn, slots


def inspect(reference_root, raw):
    """Read main container compatibility and checkpoint without a writable mapping."""
    with store._source(raw, store.DISK_BYTES) as (fd, _), volume.reference(reference_root) as sd:
        txn, slots = _source(sd, _Disk(fd))
        return dict(xid=txn.old_xid, volumes=slots, device_tested=False)


def _reserved(txn, tools):
    """Inactive APFS metadata pages live outside ordinary spaceman free runs."""
    def ring(prefix, count):
        base, size, index, used, start = (getattr(txn, prefix + '_' + k)
                                          for k in ('base', 'blocks', 'index', 'len', 'next'))
        require(0 <= used <= size and count <= size - used and start == (index + used) % size,
                'checkpoint area still occupied')
        return [BASE + base + (start + i) % size for i in range(count)]
    n = len(txn.ephemeral)
    desc = ring('desc', (n + 100) // 101 + 1)
    unused = set(desc + ring('data', n))
    head, = struct.unpack_from('<H', txn.sm, tools.SM_IP_FREE_HEAD)
    require(head != txn.sm16(tools.SM_IP_BITMAP_OFFSET, 0) and head < txn.ip_base - txn.ip_bm_base,
            'no free spaceman bitmap')
    unused.add(BASE + txn.ip_bm_base + head)
    require(txn.ip_count <= len(txn.ip_bitmap) * 8, 'invalid internal-pool bitmap')
    unused.update(BASE + txn.ip_base + j for j in range(txn.ip_count)
                  if not txn.ip_bitmap[j // 8] & (1 << (j % 8)))
    return unused, desc[-1]


def _apply(overlay, update, observe, old, new, free, occupied, reserved, checkpoint, progress):
    require(tuple(update.STEPS) == STEPS and new[1] > old[1], 'unsupported update protocol')
    free = sorted((b, b + n) for b, n in free)
    occupied = sorted((b, b + n) for b, n in occupied)
    require(all(a[1] <= b[0] for a, b in zip(occupied, occupied[1:])), 'overlapping APFS allocations')
    # Derive the only acceptable bitmap from the actual page writes. The
    # transaction's own checksum alone cannot attest preservation of old bits.
    origin = store.PAYLOAD_OFFSET // PAGE
    bitmap = bytearray(store._read(overlay.original, PAGE, store.BITMAP_BYTES))
    committed = None
    for stage in STEPS:
        last, writes = 0, []
        for block, data in update.blocks(stage):
            end = block + len(data) // PAGE
            require(len(data) % PAGE == 0 and last <= block < end, 'short or overlapping transaction')
            if stage == 'bitmap':
                require(1 <= block < end <= store.PAYLOAD_OFFSET // PAGE, 'invalid bitmap block')
            else:
                require(BASE <= block < end <= BASE + COUNT, 'write outside main APFS')
                i = bisect_right(occupied, (end - 1, store.PAGES + BASE)) - 1
                require(i < 0 or occupied[i][1] <= block, 'write overlaps live APFS volume')
                if stage == 'pages':
                    i = bisect_right(free, (block, store.PAGES + BASE)) - 1
                    require((i >= 0 and end <= free[i][1]) or (end == block + 1 and block in reserved),
                            'write outside available APFS space')
                    if block <= checkpoint < end:
                        require(block == checkpoint and data == store.ZERO, 'early APFS commit')
                    for page in range(block - origin, end - origin):
                        bitmap[page // 8] |= 1 << (page % 8)
                elif stage == 'commit':
                    require(block == checkpoint and len(data) == PAGE, 'wrong APFS checkpoint')
                    committed = data
                else:
                    require(block == BASE and data == committed, 'wrong APFS checkpoint copy')
            overlay.put(block, data)
            writes.append((block, len(data), hashlib.sha256(data).digest()))
            last = end
        require(stage == 'bitmap' or len(writes) == 1 or (stage == 'pages' and writes),
                'missing transaction stage')
        os.fsync(overlay.temp)
        for b, length, expected in writes:
            actual = store._read(overlay.temp, b * PAGE, length)
            require(hashlib.sha256(actual).digest() == expected, 'transaction readback failed')
        if stage == 'bitmap':
            require(b''.join(overlay.read(range(1, origin)).values()) == bitmap,
                    'transaction discarded or exposed unrelated store pages')
            for target in (checkpoint - origin, FIRST):
                require(bitmap[target // 8] & (1 << (target % 8)), 'missing checkpoint page')
            blocks, expected = update.check
            digest = hashlib.sha256()
            for data in overlay.read(blocks).values():
                digest.update(data)
            require(digest.hexdigest() == expected, 'metadata readback failed')
        require(observe(overlay.read) == (old if stage in ('pages', 'bitmap') else new),
                'unexpected checkpoint or changed retained volume')
        if progress is not None:
            progress(stage)


def _installed_count(header, bitmap):
    # Initial nonzero page count is immutable. The running system may add
    # pages, including all-zero pages. Match IcelandSystemDisk.h on reopen.
    require(len(header) == PAGE and len(bitmap) == store.BITMAP_BYTES, 'incomplete store metadata')
    initial, = struct.unpack_from('<Q', header, 80)
    bits = int.from_bytes(bitmap, 'little').bit_count()
    margin = volume.M // PAGE
    require(5 <= initial <= bits <= store.PAGES - 2 * margin + 3
            and header == store.store_header(store.PAGES, initial), 'invalid initial store count or header')
    for index in range(margin):
        for page in (index, store.PAGES - index - 1):
            expected = page in (0, store.PAGES - 5, store.PAGES - 1)
            require((bitmap[page // 8] >> (page % 8)) & 1 == expected, 'invalid GPT protection bitmap')
    for page in (margin, FIRST):
        require(bitmap[page // 8] & (1 << (page % 8)), 'missing APFS container')
    return bits


def _installed(sd, system, overlay):
    _installed_count(overlay.read([0])[0], system.store.bitmap)
    for offset, data in sd.gpt(store.DISK_BYTES):
        pos = store.PAYLOAD_OFFSET + offset
        require(store._read(overlay.original, pos, len(data)) == data, 'installed GPT mismatch')
    for start, size in volume.WINDOWS.values():
        page = system.store.block(start // PAGE)
        nx = overlay.read([page])[page]
        require(nx[32:36] == b'NXSB' and nx[:8] == system.tools.checksum(nx)
                and struct.unpack_from('<IQ', nx, 36) == (PAGE, size // PAGE), 'invalid container bounds')


def rehearse(reference_root, installed, source, *, source_identity, progress=None):
    """Compare a private 300 GiB store with a trusted 299 GiB candidate disk."""
    require(isinstance(source_identity, str) and re.fullmatch('[a-f0-9]{64}', source_identity),
            'expected independently verified source disk identity')
    with store._source(source, store.DISK_BYTES) as (fd, _), \
            store._source(installed, store.STORE_BYTES) as (old, _):
        require(store._scan(fd, 0)[1]['disk_identity'] == source_identity, 'source identity mismatch')
        with volume.reference(reference_root) as sd, tempfile.TemporaryFile() as delta:
            disk = _Disk(fd)
            _, incoming = _source(sd, disk)
            overlay = _Overlay(old, delta.fileno())
            record = {'main': {'volumes': [dict(index=i, role=r, uuid=u) for i, (r, u) in incoming.items()]}}
            system = sd.SystemUpdate(overlay.read, store.PAGES, record, disk)
            require(system.store.block(system.first) == BASE and sd.SYSTEM_SLOTS == {0: 1, 2: 16},
                    'unexpected system disk format')
            _installed(sd, system, overlay)
            txn, before = _inventory(sd, system.tools, system.live)
            require(txn.sb == system.live.read([0])[0], 'installed checkpoint not complete')
            report = dict(data_uuid=before[1][1], vm_uuid=before[3][1], source_identity=source_identity,
                          installed_xid=system.xid, device_tested=False)
            if not system.differs():
                return dict(report, status='unchanged')
            require(before[0] != incoming[0], 'Preboot alone is not a system update')
            after = before | {i: incoming[i] for i in sd.SYSTEM_SLOTS}
            reserved, checkpoint = _reserved(txn, system.tools)
            with system.refusal():
                occupied = [(BASE + b, n) for _, _, block, apsb in txn.volumes()
                            for b, n in system.tools.Volume(txn.source, block, apsb).runs()]
            free = system.free_runs()
            plan, update = system.replace()
            require(plan['xid'][0] == system.xid, 'installed checkpoint changed')

            def observe(read):
                current = sd.SystemUpdate(read, store.PAGES)
                _, slots = _inventory(sd, current.tools, current.live)
                return slots, current.xid

            _apply(overlay, update, observe, (before, system.xid), (after, plan['xid'][1]),
                   free, occupied, reserved, checkpoint, progress)
            return dict(report, status='rehearsed', candidate_xid=plan['xid'][1], stages=list(STEPS),
                        data_blocks=plan['data_blocks'], metadata_blocks=plan['metadata_blocks'])
