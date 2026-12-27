#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Inventory immutable volume allocations in an offline, fully populated lab disk.

This is an input to an independent verifier, never a certificate or authority.
Do not derive trust from an installed disk or use this to authorize mounting.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import uuid

import iceland_store as store
import iceland_volume as volume
import iceland_volume_update as update
from iceland_layout import require
from iceland_volume_update import COUNT, FIRST, PAGE


HEADER = struct.pack('<8sIIQQ', b'ICEMAP01', 1, PAGE, store.PAGES, 2)
PROTECTED = {0: (1, volume.IDS['Macintosh HD'], volume.DATA),
             2: (16, volume.IDS['Preboot'], volume.NONE)}


def compact(runs):
    out = []
    for start, size in sorted(runs):
        require(0 < start < start + size <= COUNT, 'invalid allocation')
        if out:
            last, length = out[-1]
            require(last + length <= start, 'overlapping allocation')
            if last + length == start:
                out[-1] = (last, length + size)
                continue
        out.append((start, size))
    require(0 < len(out) <= 1 << 20, 'unsupported extent count')
    return out


def disjoint(slots, free):
    require(set(slots) == {0, 1, 2, 3}, 'unexpected volume set')
    ordered = [(s, s + n) for runs in slots.values() for s, n in runs]
    ordered.extend((s, s + n) for s, n in free)
    last = 0
    for start, stop in sorted(ordered):
        require(last <= start < stop <= COUNT, 'conflicting allocation or free space')
        last = stop


def entry(slot, superblock, runs, read):
    require(slot in PROTECTED and runs == compact(runs)
            and any(a <= superblock < a + n for a, n in runs), 'missing or invalid protected volume')
    role, identifier, group = PROTECTED[slot]
    descriptor = struct.pack('<II16s16sQQ', slot, role, uuid.UUID(identifier).bytes,
                             uuid.UUID(group).bytes, superblock, len(runs))
    table = b''.join(struct.pack('<QQ', start, count) for start, count in runs)
    digest = hashlib.sha384(HEADER + descriptor + table)
    for start, count in runs:
        while count:
            take = min(count, 1024)
            data = read(start, take)
            require(len(data) == take * PAGE, 'short volume read')
            digest.update(data)
            count -= take
            start += take
    return descriptor + digest.digest() + table


def _ranges(tools, txn):
    slots, heads = {}, {}
    for index, _, block, apsb in txn.volumes():
        require(index not in slots, 'duplicate APFS slot')
        obj = tools.Volume(txn.source, block, apsb, files=True)
        runs = compact(obj.runs())
        # The pinned volume tool reads both the extent reference tree and
        # file extents. No extra physical file page may escape this inventory.
        require(sum(n for _, n in runs) == obj.blocks() + 1
                and compact(tools.merge(runs + obj.file_extents())) == runs,
                'unaccounted file extents')
        slots[index], heads[index] = runs, block
        del obj
    disjoint(slots, txn.free_runs())
    return slots, heads


def inventory(ref, disk):
    with store._source(disk, store.DISK_BYTES) as (fd, _), volume.reference(ref) as sd:
        volume._layout(sd, disk)
        txn, _ = update._source(sd, update._Disk(fd))
        slots, heads = _ranges(sd.volume_tools(), txn)

        def read(start, count):
            return store._read(fd, (FIRST + start) * PAGE, count * PAGE)

        raw = HEADER
        report = {'format': 'ICEMAP01', 'boot_authorized': False, 'volumes': {}}
        for index in PROTECTED:
            item = entry(index, heads[index], slots[index], read)
            raw += item
            report['volumes'][str(index)] = dict(ranges=len(slots[index]), superblock=heads[index],
                pages=sum(n for _, n in slots[index]), sha384=item[56:104].hex())
        report['map_sha384'] = hashlib.sha384(raw).hexdigest()
        return raw, report


def _logical(fd, bitmap, first, count):
    require(0 <= first < first + count <= COUNT and count <= 1024, 'invalid page range')
    base = FIRST + first
    chunk = bytearray(store._read(fd, store.PAYLOAD_OFFSET + base * PAGE, count * PAGE))
    for i in range(count):
        page = base + i
        if not bitmap[page // 8] & (1 << (page % 8)):
            chunk[i * PAGE:(i + 1) * PAGE] = store.ZERO
    return chunk


def verify_store(ref, mapping, expected, installed):
    """Rewalk the store, including the current container's object map, read-only.

    Matching is evidence of allocation and content stability only. A digest
    supplied by the same disk cannot establish its authenticity.
    """
    limit = len(HEADER) + 2 * (104 + (1 << 20) * 16)
    path = Path(mapping)
    volume.regular(path, path.lstat().st_size)
    data = volume.clean.layout.read_file(path, limit)
    require(data.startswith(HEADER) and hashlib.sha384(data).hexdigest() == expected, 'map digest mismatch')
    with store._source(installed, store.STORE_BYTES) as (fd, _), volume.reference(ref) as sd:
        with tempfile.TemporaryFile() as temp:
            overlay = update._Overlay(fd, temp.fileno())
            system = sd.SystemUpdate(overlay.read, store.PAGES)
            update._installed(sd, system, overlay)
            txn, volumes = update._inventory(sd, system.tools, system.live)
            require(txn.sb == system.live.read([0])[0], 'installed checkpoint not complete')
            slots, heads = _ranges(system.tools, txn)

            def read(start, count):
                return _logical(fd, system.store.bitmap, start, count)

            actual = HEADER
            for index in PROTECTED:
                require(volumes[index] == PROTECTED[index][:2], 'unexpected volume identity')
                actual += entry(index, heads[index], slots[index], read)
            require(actual == data, 'protected allocations or contents changed')
            return dict(map_sha384=expected, matched=True, boot_authorized=False)


def main():
    cmd = argparse.ArgumentParser(description=__doc__)
    cmd.add_argument('--reference', type=Path, required=True)
    ops = cmd.add_subparsers(dest='op', required=True)
    create = ops.add_parser('inventory')
    create.add_argument('--disk', type=Path, required=True)
    create.add_argument('--out', type=Path, required=True)
    check = ops.add_parser('check')
    check.add_argument('--store', type=Path, required=True)
    check.add_argument('--mapping', type=Path, required=True)
    check.add_argument('--expected', required=True)
    args = cmd.parse_args()
    os.umask(0o077)
    if args.op == 'check':
        print(json.dumps(verify_store(args.reference, args.mapping, args.expected, args.store), indent=2))
        return
    from iceland_volume_prepare import _destination
    dest = _destination(args.out)
    data, report = inventory(args.reference, args.disk)
    with dest.open('xb') as handle:
        require(handle.write(data) == len(data), 'short map write')
        handle.flush()
        os.fsync(handle.fileno())
    require(dest.read_bytes() == data, 'map readback failed')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
