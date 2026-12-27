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

    def test_apsb_binding_and_immutable_fields(self):
        base = cp.fixture()
        packet = bytearray(b''.join(base[i] for i in cp.VOLUMES))

        def pair(slot, old, new, good, updated=0, steps=3):
            packet.extend(bytes([slot, updated, steps, good]) + old + new)

        for i, block in enumerate(cp.VOLUMES):
            old = base[block]
            pair(i, old, old, True)
            pair(4, old, old, False)
            changed = old.copy()
            changed[256] ^= 1
            pair(i, old, cp.seal(changed), False)
            for steps in (1, 3):
                new = cp.fixture(cp.XID+steps)[block]
                pair(i, old, new, True, 1, steps)
                if i in (1, 3):
                    newer = old.copy()
                    struct.pack_into('<Q', newer, 16, cp.XID+steps)
                    for at in (64, 88, 176, 184, 224, 256, 352):
                        newer[at] = 1
                    pair(i, old, cp.seal(newer), True, i, steps)
                    for pos in (0, 8, 16, 24, 28, 32, 36, 40, 48, 56, 72, 80, 96, 108, 116, 124,
                                160, 168, 216, 240, 264, 272, 704, 964, 976, 1008, 1024, 4095):
                        bad = newer.copy()
                        bad[pos] ^= 1
                        pair(i, old, cp.seal(bad) if pos else bad, False, i, steps)
                    pair(i, newer, newer, False, i, steps)
                    # A Data/VM tree can rotate to another ordinary page.
                    # It cannot alias the other tree, a container object,
                    # a volume header or the protected checkpoint rings.
                    first, last = old.copy(), newer.copy()
                    struct.pack_into('<4Q', first, 128, 301, 1300, 311, 320)
                    struct.pack_into('<4Q', last, 128, 302, 1300, 312, 320)
                    pair(i, cp.seal(first), cp.seal(last), True, i, steps)
                    for position, value in ((128, 0), (128, 312), (144, cp.DESC), (144, cp.DATA),
                                            (144, 200), (144, 320), (136, 1301), (152, 321)):
                        bad = last.copy()
                        struct.pack_into('<Q', bad, position, value)
                        pair(i, first, cp.seal(bad), False, i, steps)
                    for at in (176, 224, 232, 960):
                        bad = first.copy()
                        bad[at] = 2
                        pair(i, cp.seal(bad), last, False, i, steps)
        subprocess.run([self.exe, 'volume'], cwd=self.exe.parent, input=packet, check=True, timeout=10)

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
