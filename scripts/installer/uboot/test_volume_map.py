# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only ICEMAP01 vectors. No images, devices or kernel entry points."""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_volume as volume
import iceland_volume_map as maps

PAGES = volume.DISK // 4096
MAIN = volume.WINDOWS['main'][1] // 4096
HEADER = struct.Struct('<8sIIQQ')
ITEM = struct.Struct('<II16s16sQQ48s')
SPAN = struct.Struct('<QQ')
SYSTEM = ((1, 2), (5, 1), (100, 7), (MAIN-1, 1))
PREBOOT = ((3, 2), (8, 7), (99, 1))
MAX = (1 << 64) - 1


def guid(name):
    return uuid.UUID(volume.IDS[name]).bytes


def item(slot, role, name, group, sb, spans, count=None):
    return (ITEM.pack(slot, role, guid(name), group, sb, len(spans) if count is None else count,
                      hashlib.sha384(name.encode()).digest()) +
            b''.join(SPAN.pack(*pair) for pair in spans))


def fixture(system=SYSTEM, preboot=PREBOOT, root=5, cache=14, count=None):
    return (HEADER.pack(b'ICEMAP01', 1, 4096, PAGES, 2) +
            item(0, 1, 'Macintosh HD', guid('Data'), root, system, count) +
            item(2, 16, 'Preboot', bytes(16), cache, preboot))


class VolumeMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.test = cls.root / 'map-test'
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra',
                        '-Werror', '-fno-exceptions', '-fno-rtti', HERE / 'test_volume_map.cpp',
                        *libs, '-o', cls.test], cwd=cls.root, check=True, timeout=60)

    def check(self, data, mode='reject', *, pinned=None):
        # The pin is test input supplied separately from the map. Malformed
        # structure tests deliberately carry a matching pin.
        (self.root / 'pin').write_bytes(hashlib.sha384(data if pinned is None else pinned).digest())
        (self.root / 'map').write_bytes(data)
        subprocess.run([self.test, mode], cwd=self.root, check=True, timeout=20)

    def test_whole_disk_queries_and_guard(self):
        self.check(fixture(), 'query')

    def test_offline_writer_interoperability(self):
        def read(first, count):
            return b''.join(struct.pack('<Q', n) * 512 for n in range(first, first+count))
        raw = (maps.HEADER + maps.entry(0, 5, list(SYSTEM), read) +
               maps.entry(2, 14, list(PREBOOT), read))
        self.check(raw, 'query')

    def test_outer_bitmap_changes(self):
        width = 4096*8
        first = volume.WINDOWS['main'][0] // 4096
        system = ((1, 2), (5, 1), (9*width-2-first, 6), (MAIN-1, 1))
        preboot = ((3, 2), (8, 7), (11*width-7-first, width+18))
        self.check(fixture(system, preboot), 'bitmap')

    def test_independent_digest_covers_both_entries(self):
        original = fixture()
        for index in (0, HEADER.size+56, len(original)-SPAN.size-1):
            with self.subTest(index=index):
                changed = bytearray(original)
                changed[index] ^= 1
                self.check(changed, 'mismatch', pinned=original)

    def test_header_identity_and_length(self):
        original = fixture()
        second = HEADER.size + ITEM.size + len(SYSTEM)*SPAN.size
        for index in (0, 8, 12, 16, 24, 31, 32, 36, 40, 56, second, second+4, second+8, second+24):
            with self.subTest(index=index):
                changed = bytearray(original)
                changed[index] ^= 1
                self.check(changed)
        for n in (0, 31, 32, second-1, second, second+ITEM.size-1, len(original)-1):
            with self.subTest(truncate=n):
                self.check(original[:n])
        self.check(original + b'\0')
        self.check(original[:32] + original[second:] + original[32:second])

    def test_invalid_intervals(self):
        for spans in (((0, 1), (5, 1)), ((5, 0),), ((5, 2), (6, 1)), ((5, 1), (6, 1)),
                      ((5, 1), (1, 1)), ((5, 1), (MAIN-1, 2)), ((5, 1), (MAIN, 1)),
                      ((5, MAX),), ((5, 1), (MAX, 2)), ((5, 1), (13, 2)), ((2, 5),)):
            with self.subTest(spans=spans):
                self.check(fixture(system=spans))
        for count in (0, 1_048_577, MAX):
            with self.subTest(count=count):
                self.check(fixture(count=count))
        for sb in (0, 6, MAIN, MAX):
            with self.subTest(root=sb):
                self.check(fixture(root=sb))
        self.check(fixture(cache=7))
        self.check(fixture(preboot=((3, 3), (14, 1))))
        self.check(fixture(preboot=((14, 1), (14, 3))))
        self.check(fixture(preboot=((14, 1), (MAIN-1, 1))))

    def test_upper_bound_and_interleaved_ranges(self):
        # Maximal valid input, 2^20 disjoint ranges per volume. A quadratic
        # overlap scan will not complete within the host test timeout.
        ranges = 1 << 20
        data = bytearray(HEADER.size + 2*(ITEM.size+ranges*SPAN.size))
        HEADER.pack_into(data, 0, b'ICEMAP01', 1, 4096, PAGES, 2)
        pos = HEADER.size
        for slot, name in ((0, 'Macintosh HD'), (2, 'Preboot')):
            start = 1 if slot == 0 else 2
            ITEM.pack_into(data, pos, slot, 1 if slot == 0 else 16, guid(name),
                           guid('Data') if slot == 0 else bytes(16), start, ranges,
                           hashlib.sha384(name.encode()).digest())
            pos += ITEM.size
            for i in range(ranges):
                SPAN.pack_into(data, pos, start+2*i, 1)
                pos += SPAN.size
        self.check(data, 'maximum')
        self.check(data + b'\x00')


if __name__ == '__main__':
    unittest.main()
