# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic snapshots only. No file-backed APFS or write path."""
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_checkpoint as cp


def container(new):
    p = cp.fixture(49+new, 0 if new else 94)[0]
    p[72:88] = bytes([7])+bytes(15)
    struct.pack_into('<IIIIII', p, 128, 2 if new else 0, 5 if new else 0,
                     0 if new else 94, 2, 0 if new else 8971, 5)
    struct.pack_into('<Q', p, 152, 1100)
    struct.pack_into('<Q', p, 160, 121 if new else 101)
    struct.pack_into('<4Q', p, 184, 1026, 1028, 1030, 1032)
    return cp.seal(p)


class TransitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.exe = Path(temp.name) / 'transition'
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra',
                        '-Werror', '-fno-exceptions', '-fno-rtti', HERE / 'test_transition.cpp',
                        '-o', cls.exe], cwd=temp.name, check=True, timeout=60)

    def check(self, case):
        subprocess.run([self.exe, case], cwd=self.exe.parent, check=True, timeout=10)

    def test_single_and_multiple_transactions(self):
        self.check('advance')

    def test_aliases_and_geometry(self):
        self.check('alias')

    def test_version_and_identity_changes(self):
        self.check('identity')

    def test_wrapped_rings_and_container_fields(self):
        old, new = container(False), container(True)

        def check(raw, expected=1):
            rc = subprocess.run([self.exe, 'container'], check=False, cwd=self.exe.parent,
                                input=old+raw, timeout=10).returncode
            self.assertEqual(rc, expected)

        check(new, 0)
        for off, value in ((16, 51), (72, 8), (88, 4095), (152, 1101), (160, 122),
                           (168, 1045), (176, 7), (184, 1040), (1312, 1), (4092, 1)):
            raw = new.copy()
            struct.pack_into('<I', raw, off, value)
            check(cp.seal(raw))
        raw = new.copy()
        struct.pack_into('<I', raw, 88, 4097)
        check(cp.seal(raw), 0)
        for offset, index, next_value in ((136, 2, 4), (144, 5, 10)):
            raw = new.copy()
            struct.pack_into('<I', raw, offset, index)
            struct.pack_into('<I', raw, 128 if offset == 136 else 132, next_value)
            check(cp.seal(raw))


if __name__ == '__main__':
    unittest.main()
