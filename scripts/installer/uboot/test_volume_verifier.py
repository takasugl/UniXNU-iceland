# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Cross-check the C++ verifier against the Python ICEMAP01 writer using generated pages."""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_volume_map as maps


def fixture(large=False, aligned=False):
    def read(first, count):
        return b''.join(struct.pack('<Q', maps.FIRST + p) * 512 for p in range(first, first+count))
    system = [(1, 1), (10, 1031 if large else 6), (1200, 2)]
    preboot = [(2, 2), (2000, 5), (maps.COUNT-2, 2)]
    if aligned:
        # The first two physical groups are clipped at main+1 and split
        # after page 6. The second group is shared by both volume maps.
        system = [(4, 8), (14, 2)]
        preboot = [(12, 2), (25, 2), (maps.COUNT-2, 2)]
    return (maps.HEADER + maps.entry(0, 11, system, read) +
            maps.entry(2, maps.COUNT-1, preboot, read))


class VerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        cls.test = cls.root / 'test'
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra', '-Werror',
                        '-fno-exceptions', '-fno-rtti', '-O2', HERE / 'test_volume_verifier.cpp',
                        *libs, '-o', cls.test], cwd=cls.root, check=True, timeout=60)

    def check(self, data, mode, pinned=None):
        (self.root / 'map').write_bytes(data)
        (self.root / 'pin').write_bytes(hashlib.sha384(data if pinned is None else pinned).digest())
        subprocess.run([self.test, mode], cwd=self.root, check=True, timeout=20)

    def test_streaming_and_bad_arguments(self):
        self.check(fixture(), 'normal')

    def test_large_range_chunk_limit(self):
        self.check(fixture(True), 'large')

    def test_content_windows_are_local_to_one_volume(self):
        self.check(fixture(aligned=True), 'aligned')

    def test_hash_read_and_content_failures(self):
        self.check(fixture(), 'faults')

    def test_wrong_whole_map_pin_or_invalid_structure_never_reads(self):
        data = fixture()
        for p in (0, 88, len(data)-1):
            damaged = bytearray(data)
            damaged[p] ^= 1
            self.check(damaged, 'before-read', pinned=data)
        self.check(data[:-1], 'before-read')
        self.check(data + b'\0', 'before-read')

    def test_content_check_after_successful_map_pin(self):
        for offset in (32, 32+104+3*16):
            data = bytearray(fixture())
            data[offset + 56] ^= 1
            self.check(data, 'bad-entry')
        # A valid second protected superblock within the same range must
        # change the digest, even when every volume page is identical.
        changed = bytearray(fixture())
        struct.pack_into('<Q', changed, 32+40, 12)
        self.check(changed, 'bad-entry')


if __name__ == '__main__':
    unittest.main()
