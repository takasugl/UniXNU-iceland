# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic ICESTR01 inputs only. Pass the independent scope and index on stdin."""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import frozen_store as fs

PIN = hashlib.sha384(b'test volume map').digest()
ID = bytes(range(16))
MAX = (1 << 64) - 1
PRIMARY = fs.BASE // 32
LAST = fs.CHUNKS - 1
ROWS = (0, 1, 3, PRIMARY, LAST-1, LAST)


def digest(index):
    blocks = range(index*32, min((index+1)*32, fs.BLOCKS))
    return hashlib.sha384(b''.join(bytes([1+n % 251])*4096 for n in blocks)).digest()


def fixture(rows=ROWS, *, pin=PIN, identity=ID, generation=7, xid=8):
    return (fs.HEADER.pack(b'ICESTR01', 1, 32, fs.BLOCKS, generation, xid, identity, pin, len(rows)) +
            b''.join(fs.ENTRY.pack(n, digest(n)) for n in rows))


class FrozenReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.test = root / 'reader'
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra',
                        '-Werror', '-fno-exceptions', '-fno-rtti', HERE / 'test_frozen_store.cpp',
                        *libs, '-o', cls.test], cwd=root, check=True, timeout=60)

    def check(self, data, mode='reject', *, expected=None, pin=PIN, identity=ID, generation=7, xid=8):
        if expected is None:
            expected = hashlib.sha384(data).digest()
        scope = struct.pack('<48s48s16sQQQ', expected, pin, identity, generation, xid, len(data))
        subprocess.run([self.test, mode], input=scope+data, cwd=self.test.parent, check=True, timeout=15)

    def test_ranges_holes_failures_and_reload(self):
        self.check(fixture(), 'reads')
        self.check(fixture((0, PRIMARY)), 'empty-tail')

    def test_large_index_and_scope_upper_bounds(self):
        rows = (*range(4096), PRIMARY, LAST)
        data = (fs.HEADER.pack(b'ICESTR01', 1, 32, fs.BLOCKS, MAX, MAX-1, ID, PIN, len(rows)) +
                b''.join(fs.ENTRY.pack(i, PIN) for i in rows))
        self.check(data, 'large', generation=MAX, xid=MAX-1)

    def test_separate_index_pin(self):
        data = fixture()
        changed = data[:-1] + bytes([data[-1] ^ 1])
        self.check(changed, expected=hashlib.sha384(data).digest())
        self.check(data, expected=bytes(48))

    def test_bad_format_with_matching_pin(self):
        data = fixture()
        for pos in (0, 8, 12, 16, 24, 32, 40, 56, 104, 111):
            with self.subTest(offset=pos):
                changed = bytearray(data)
                changed[pos] ^= 1
                self.check(changed)
        for length in (0, 111, 112, 168, len(data)-1):
            with self.subTest(size=length):
                self.check(data[:length])
        self.check(data+bytes(56))
        self.check(data+b'x')
        for args in ({'pin': bytes(48)}, {'identity': bytes(16)}, {'generation': 0},
                     {'xid': 0}, {'xid': MAX}):
            with self.subTest(field=next(iter(args))):
                self.check(fixture(**args), **args)

    def test_noncanonical_entries(self):
        data = fixture()
        for slot, index, value in ((0, 1, PIN), (2, 1, PIN), (2, 0, PIN), (3, PRIMARY+1, PIN),
                                   (5, LAST+1, PIN), (5, MAX, PIN), (1, 1, bytes(48)),
                                   (1, 1, fs.ZERO_HASH), (5, LAST, fs.LAST_ZERO_HASH)):
            with self.subTest(row=slot, new_index=index):
                changed = bytearray(data)
                fs.ENTRY.pack_into(changed, fs.HEADER.size+slot*fs.ENTRY.size, index, value)
                self.check(changed)
        self.check(fixture((1, PRIMARY)))


if __name__ == '__main__':
    unittest.main()
