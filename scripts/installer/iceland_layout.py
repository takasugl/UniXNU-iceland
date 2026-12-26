#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline OPD2513 layout check for 300 GiB unixnu with 283 GiB Data.

Supply both GPT regions, the LUN0 byte count and a 4096-byte SHNGROOT header.
An existing installation also requires the packed Data seed and SHNGDATA
header plus bitmap. Any other layout is rejected without a migration.

Fresh plans check geometry only. F2FS shrinkability, the contents of Data
and bootability remain unverified. No devices are opened or images written.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import zlib

CORE = Path(os.environ.get('UNIXNU_ROOT') or Path(__file__).resolve().parents[3] / 'UniXNU')
sys.path[:0] = [str(CORE / 'scripts'), str(CORE / 'drivers/DarwinBoot/Test')]
from dual_sys.gpt import GPT, LINUX_DATA, require
import packed_ramdisk as packed

BLOCK = 4096
GIB = 1 << 30
# Fixed profile shared by the installed U-Boot and IcelandDataPolicy.h.
DISK_BLOCKS = 124444672
USER_FIRST = 4444908
MACOS_FIRST = 45801216
MACOS_BYTES = 300 * GIB
MACOS_LAST = MACOS_FIRST + MACOS_BYTES // BLOCK - 1
ROOT_BLOCKS = 4264192
DATA_BYTES = 283 * GIB
DATA_PAGES = DATA_BYTES // BLOCK
METADATA_BLOCKS = 1 + (DATA_PAGES + BLOCK * 8 - 1) // (BLOCK * 8)
ROOT_DIGEST = '8b92a6afa5ae0af1184d264593714b92cb6236c5b6ef4f74070b6e15eb490647'
SEED_ID = '2ebacb1dd7bea9bcfab12f3e28c200508d99403aa116a150cd452126d4ced5b0'


def read_file(path, limit):
    require(path.is_file() and not path.is_symlink(), f'expected a regular backup file: {path}')
    with path.open('rb') as stream:
        size = os.fstat(stream.fileno()).st_size
        require(0 < size <= limit, f'unexpected file size: {path}')
        data = stream.read(size + 1)
    require(len(data) == size, 'input changed size while being read')
    return data


def check_root(header):
    require(len(header) == BLOCK and hashlib.sha256(header[:-32]).digest() == header[-32:],
            'invalid SHNGROOT manifest checksum or length')
    require(header[-32:].hex() == ROOT_DIGEST and
            struct.unpack_from('<8sIIQ', header) == (b'SHNGROOT', 1, 3, ROOT_BLOCKS * BLOCK),
            'SHNGROOT does not match the installed storage driver')


def check_existing_data(seed, metadata, *, expected_seed=None):
    if expected_seed is None:
        expected_seed = SEED_ID
    logical, extents = packed.regions(seed)
    require(logical == DATA_BYTES and extents, 'only the 283 GiB Data seed is supported')
    require(len(metadata) == METADATA_BLOCKS * BLOCK, 'unexpected Data metadata length')
    magic, version, length, count, identity, generation, crc = struct.unpack_from('<8sIIQ32sII', metadata)
    require((magic, version, length) == (b'SHNGDATA', 1, 64) and generation >= 2 and
            crc == zlib.crc32(metadata[:60]) and not any(metadata[64:BLOCK]), 'bad Data header')
    require(count == DATA_PAGES and identity.hex() == expected_seed == packed.seed_identity(logical, extents),
            'Data header or seed does not match the 283 GiB profile')
    # 283 GiB fills 2264 whole bitmap blocks. The resume-only driver rejects an empty overlay.
    require(any(memoryview(metadata)[BLOCK:]), 'cannot resume empty Data')


def partition(gpt, name):
    matches = [e for e in gpt.entries if e['name'].casefold() == name]
    require(len(matches) == 1 and matches[0]['name'] == name, f'expected exactly one {name}')
    return matches[0]


def preview(gpt, root, *, seed=None, metadata=None, expected_seed=None):
    """Fresh plans only split in memory. Existing installations only allow inspection."""
    require(gpt.sector == BLOCK and gpt.total == DISK_BLOCKS and gpt.h['count'] <= 128 and
            gpt.h['last'] == DISK_BLOCKS - 6, 'unsupported OPD2513 disk geometry')
    user = partition(gpt, 'userdata')
    require(user['start'] == USER_FIRST, 'unexpected Android userdata start')
    check_root(root)
    installed = any(e['name'].casefold() == 'unixnu' for e in gpt.entries)
    if not installed:
        require(seed is None and metadata is None, 'unexpected existing Data on a fresh plan')
        require(user['end'] == gpt.h['last'], 'expected stock userdata to reach the end of usable space')
        primary, backup, _ = gpt.split(MACOS_BYTES, user['index'])
        gpt = GPT(primary, backup, BLOCK, gpt.total)
        user = partition(gpt, 'userdata')

    part = partition(gpt, 'unixnu')
    entry = (part['index'] - 1) * 128
    require(user['end'] == MACOS_FIRST - 1 and part['start'] == MACOS_FIRST and
            part['end'] == MACOS_LAST and gpt.table[entry:entry + 16] == LINUX_DATA and
            part['end'] == max(p['end'] for p in gpt.entries), 'expected the fixed 300 GiB unixnu layout')
    if installed:
        require(seed is not None and metadata is not None, 'inspection requires the Data seed and metadata')
        check_existing_data(seed, metadata, expected_seed=expected_seed)
    overlay = MACOS_FIRST + ROOT_BLOCKS
    after = overlay + METADATA_BLOCKS + DATA_PAGES
    require(after <= MACOS_LAST + 1, 'Data crosses the end of unixnu')
    return dict(mode='inspect' if installed else 'preview', writes_enabled=False, geometry_only=True,
                android_bytes=(user['end'] - user['start'] + 1) * BLOCK,
                unixnu_first_lba=MACOS_FIRST, unixnu_last_lba=MACOS_LAST, macos_bytes=MACOS_BYTES,
                root_reserved_bytes=ROOT_BLOCKS * BLOCK, overlay_lba=overlay,
                metadata_bytes=METADATA_BLOCKS * BLOCK, data_first_lba=overlay + METADATA_BLOCKS,
                data_last_lba=after - 1, data_bytes=DATA_BYTES, tail_after_data_bytes=(MACOS_LAST + 1 - after) * BLOCK)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('primary', 'backup', 'root-header', 'seed', 'metadata'):
        parser.add_argument('--' + name, type=Path, required=name not in ('seed', 'metadata'))
    parser.add_argument('--disk-bytes', required=True, type=int, help='recorded LUN0 size in bytes')
    args = parser.parse_args()
    try:
        require(args.disk_bytes > 0 and args.disk_bytes % BLOCK == 0, 'invalid disk size')
        gpt = GPT(read_file(args.primary, 6 * BLOCK), read_file(args.backup, 5 * BLOCK),
                  BLOCK, args.disk_bytes // BLOCK)
        plan = preview(gpt, read_file(args.root_header, BLOCK),
                       seed=read_file(args.seed, packed.MAX_INPUT) if args.seed else None,
                       metadata=read_file(args.metadata, METADATA_BLOCKS * BLOCK) if args.metadata else None)
    except (OSError, ValueError, struct.error) as error:
        parser.error(str(error))
    print(json.dumps(plan, indent=2))


if __name__ == '__main__':
    main()
