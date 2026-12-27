# SPDX-License-Identifier: BSD-2-Clause-Patent
"""RAM-only coalescing under synthetic Data and VM checkpoints."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import test_checkpoint as cp
import test_live_view


class RamDelta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.exe = Path(work.name)/'ram'
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra', '-Werror',
                        '-fno-exceptions', '-fno-rtti', '-O2', Path(__file__).with_suffix('.cpp'),
                        '-o', cls.exe], check=True, timeout=60)
        old = cp.fixture()
        data = test_live_view.LiveTests.advance(1, (1,), old[cp.LEAF])
        vm = test_live_view.LiveTests.advance(2, (3,), data[cp.LEAF+10])
        packet = bytearray(cp.mapping())
        for group in (old, data, vm):
            # Commit only after the matching descriptor has been read back.
            for i in sorted(group, key=lambda k: (not k, k)):
                packet += struct.pack('<Q', cp.update.FIRST+i) + group[i]
        cls.packet = packet

    def run_mode(self, *names):
        for name in names:
            with self.subTest(name=name):
                subprocess.run([self.exe, name], input=self.packet, check=True, timeout=15)

    def test_rollback_compaction_capacity_and_corruption(self):
        self.run_mode('pages', 'corrupt')

    def test_collision_wraparound_after_commits_and_aborts(self):
        self.run_mode('collisions')

    def test_repeated_partial_writes_and_two_verified_checkpoints(self):
        self.run_mode('valid')

    def test_fail_closed_on_missing_vm_torn_header_protection_or_full_pool(self):
        self.run_mode('vm-denied', 'torn', 'system', 'full')


if __name__ == '__main__':
    unittest.main()
