# SPDX-License-Identifier: BSD-2-Clause-Patent
"""In-memory rc9 APFS tests. Optional --check uses only read-only regular inputs."""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_store as store
import iceland_volume as volume
import iceland_volume_map as maps
import iceland_volume_update as update

DESC, DATA, OMAP, LEAF = 3538320, 3529017, 100, 101
VOLUMES = (200, 210, 220, 230)
XID = 27


def seal(page):
    a = b = 0
    for word in struct.unpack_from('<1022I', page, 8):
        a += word
        b += a
    mod = 0xffffffff
    first = mod - (a + b) % mod
    struct.pack_into('<II', page, 0, first, mod - (first + a) % mod)
    return page


def obj(oid, xid, kind, subtype=0):
    page = bytearray(4096)
    struct.pack_into('<QQII', page, 8, oid, xid, kind, subtype)
    return page


def fixture(xid=XID, index=0):
    slots = (1026, 1027, 1028, 1029)
    sb = obj(1, xid, 0x80000001)
    struct.pack_into('<4sIQQQQ', sb, 32, b'NXSB', 4096, update.COUNT, 0, 0, 2)
    sb[72:88] = uuid.UUID(int=1).bytes
    struct.pack_into('<QQIIQQIIIIIIQQQII4Q', sb, 88, 4096, xid+1, 96, 8976, DESC, DATA,
                     (index+2) % 96, 5, index, 2, 0, 5, 1030, OMAP, 1025, 0, 100, *slots)
    cpm = obj(DESC+index, xid, 0x4000000c)
    struct.pack_into('<II', cpm, 32, 1, 5)
    for i, (kind, oid) in enumerate(((17, 1025), (18, 1031), (5, 1030), (2, 1032), (2, 1033))):
        struct.pack_into('<IIIIQQQ', cpm, 40+i*40, 0x80000000 | kind, 9 if kind == 2 else 0,
                         4096, 0, 0, oid, DATA+i)
    omap = obj(OMAP, xid, 0x4000000b)
    struct.pack_into('<IIIIQ', omap, 32, 1, 0, 0x40000002, 0x40000002, LEAF)
    leaf = obj(LEAF, xid, 0x40000002, 11)
    struct.pack_into('<HHI8H', leaf, 32, 7, 0, 4, 0, 448, 64, 3424, 65535, 0, 65535, 0)
    struct.pack_into('<6IQQ', leaf, 4056, 18, 4096, 16, 16, 16, 16, 4, 1)
    pages = {DESC+i: bytes(4096) for i in range(96)}
    pages[0] = seal(sb)
    pages[DESC+index] = seal(cpm)
    pages[DESC+(index+1) % 96] = sb.copy()
    pages[OMAP] = seal(omap)
    for i, (name, role) in enumerate(volume.ROLES['main']):
        version = xid if i == 1 else XID-1
        struct.pack_into('<HH', leaf, 56+i*4, i*16, (i+1)*16)
        struct.pack_into('<QQ', leaf, 504+i*16, slots[i], version)
        struct.pack_into('<IIQ', leaf, 4040-i*16, 0, 4096, VOLUMES[i])
        page = obj(slots[i], version, 13)
        struct.pack_into('<4sIQ', page, 32, b'APSB', i, 18 if i < 2 else 2)
        page[240:256] = uuid.UUID(volume.IDS[name]).bytes
        struct.pack_into('<Q', page, 264, 1)
        struct.pack_into('<H', page, 964, role)
        if i < 2:
            page[1008:1024] = uuid.UUID(volume.DATA).bytes
        pages[VOLUMES[i]] = seal(page)
    pages[LEAF] = seal(leaf)
    return pages


def mapping():
    pages = fixture()
    return maps.HEADER + b''.join(maps.entry(i, VOLUMES[i], [(VOLUMES[i], 1)], lambda p, _: pages[p])
                                  for i in (0, 2))


def compile_host(folder):
    output = Path(folder) / 'checkpoint-test'
    libraries = [] if sys.platform == 'darwin' else ['-lcrypto']
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra', '-Werror', '-O2',
                    '-fno-exceptions', '-fno-rtti', HERE / 'test_checkpoint.cpp', *libraries, '-o', output],
                   check=True, cwd=folder, timeout=60)
    return output


def invoke(host, pages, raw, pin, xid):
    packet = bytearray(struct.pack('<48sIIQ', pin, len(raw), len(pages), xid) + raw)
    for index, block in pages.items():
        packet.extend(struct.pack('<Q', update.FIRST + index))
        packet.extend(block)
    return subprocess.run([host], input=packet, timeout=10).returncode


class CheckpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.host = compile_host(tmp.name)
        cls.map = mapping()
        cls.pin = hashlib.sha384(cls.map).digest()

    def check(self, pages, accept=False, xid=XID):
        self.assertEqual(invoke(self.host, pages, self.map, self.pin, xid), 0 if accept else 1)

    def test_valid_rotation_and_missing_reads(self):
        for index in (0, 62, 95):
            self.check(fixture(index=index), True)
        for n in (0, DESC, DESC+1, DESC+95, OMAP, LEAF, *VOLUMES):
            pages = fixture()
            del pages[n]
            self.check(pages)
        self.assertEqual(invoke(self.host, fixture(), self.map, bytes(48), XID), 2)

    def test_only_data_moves_after_commit(self):
        pages = fixture(XID+1, 2)
        previous = fixture()
        for n in (DESC, DESC+1):
            pages[n] = previous[n]
        pages[300] = pages.pop(VOLUMES[1])
        struct.pack_into('<Q', pages[LEAF], 4040-16+8, 300)
        seal(pages[LEAF])
        self.check(pages, True, XID+1)
        pages[0] = previous[0]
        self.check(pages)

    def test_redirected_protected_superblocks_with_unchanged_bytes(self):
        for i in (0, 2):
            pages = fixture()
            pages[300] = pages[VOLUMES[i]].copy()
            struct.pack_into('<Q', pages[LEAF], 4040-16*i+8, 300)
            seal(pages[LEAF])
            self.check(pages)

    def test_moved_omap_and_leaf_use_absolute_snapshot_pages(self):
        pages = fixture()
        pages[310] = pages.pop(OMAP)
        pages[315] = pages.pop(LEAF)
        for index, offset, address in ((0, 160, 310), (310, 8, 310), (310, 48, 315), (315, 8, 315)):
            struct.pack_into('<Q', pages[index], offset, address)
            seal(pages[index])
        pages[DESC+1] = pages[0].copy()
        self.check(pages, True)

    def test_volume_identity_cannot_alias_container_or_ephemeral_object(self):
        for index in VOLUMES:
            pages = fixture()
            pages[0][72:88] = pages[index][240:256]
            pages[DESC+1] = seal(pages[0]).copy()
            self.check(pages)
        for oid in (1, 1026, 1027, 1028, 1029, 4096, (1 << 64)-1):
            pages = fixture()
            struct.pack_into('<Q', pages[DESC], 40+40+24, oid)
            seal(pages[DESC])
            self.check(pages)
        for index in VOLUMES:
            pages = fixture()
            pages[index][40] ^= 16
            seal(pages[index])
            self.check(pages)

    def test_corrupt_or_ambiguous_checkpoint(self):
        pages = fixture()
        pages[DESC+10] = pages[0].copy()
        self.check(pages)
        for n in (0, DESC, DESC+1, OMAP, LEAF, *VOLUMES):
            pages = fixture()
            pages[n][2] ^= 1
            self.check(pages)

    def test_bounds_and_duplicate_keys_are_rejected_before_io(self):
        for n, offset, fmt, value in (
            (0, 104, 'I', 0x80000060), (0, 148, 'I', 102), (0, 160, 'Q', (1 << 64)-1),
            (0, 192, 'Q', 1026), (DESC, 36, 'I', 0xffffffff), (OMAP, 48, 'Q', update.COUNT),
            (LEAF, 36, 'I', 0xffffffff), (LEAF, 58, 'H', 0xffff), (LEAF, 520, 'Q', 1026),
            (LEAF, 512, 'Q', XID+1), (LEAF, 4048, 'Q', (1 << 64)-1), (LEAF, 4032, 'Q', 200),
        ):
            with self.subTest(page=n, offset=offset):
                pages = fixture()
                struct.pack_into('<'+fmt, pages[n], offset, value)
                seal(pages[n])
                if n == 0:
                    pages[DESC+1] = pages[n].copy()
                self.check(pages)

    def test_well_checksummed_invalid_metadata(self):
        cases = {
            0: (8, 24, 32, 36, 40, 64, 96, 104, 112, 128, 136, 140, 160, 180, 184, 216),
            DESC: (8, 16, 24, 32, 36, 48, 72),
            OMAP: (8, 24, 36, 40, 48, 56),
            LEAF: (8, 24, 28, 32, 34, 36, 40, 42, 56, 58, 504, 512, 4040, 4044, 4056, 4080),
            VOLUMES[0]: (8, 16, 24, 32, 36, 240, 264, 964, 1008),
            VOLUMES[1]: (36, 240, 964, 1008),
            VOLUMES[2]: (8, 16, 240, 964, 1008),
            VOLUMES[3]: (240, 964),
        }
        for n, offsets in cases.items():
            for off in offsets:
                with self.subTest(page=n, offset=off):
                    pages = fixture()
                    pages[n][off] ^= 1
                    seal(pages[n])
                    if n == 0:
                        pages[DESC+1] = pages[n].copy()
                    self.check(pages)


def check_files():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    for name in ('reference', 'disk', 'map'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--map-sha384', required=True)
    args = parser.parse_args()
    # Only the pages needed by the host check cross the pipe. No raw image or
    # metadata dumps, no block device descriptors and no persistent fixtures.
    size = args.map.lstat().st_size
    volume.regular(args.map, size)
    if not 0 < size <= 34 << 20:
        raise ValueError('map length')
    raw = args.map.read_bytes()
    if hashlib.sha384(raw).hexdigest() != args.map_sha384:
        raise ValueError('map digest')
    with store._source(args.disk, store.DISK_BYTES) as (fd, _), volume.reference(args.reference) as sd:
        txn, _ = update._source(sd, update._Disk(fd))
        if (txn.desc_base, txn.desc_blocks) != (DESC, 96):
            raise ValueError('unsupported checkpoint geometry')
        indices = [0, *range(DESC, DESC+96), txn.omap_block, txn.leaf.block,
                   *(block for _, _, block, _ in txn.volumes())]
        pages = txn.source.read(indices)
        with tempfile.TemporaryDirectory() as tmp:
            if invoke(compile_host(tmp), pages, raw, bytes.fromhex(args.map_sha384), txn.old_xid):
                raise ValueError('checkpoint did not match map')
        print('Checkpoint matches the reference and pinned volume locations. No boot authorization.')


if __name__ == '__main__':
    if '--check' in sys.argv:
        check_files()
    else:
        unittest.main()
