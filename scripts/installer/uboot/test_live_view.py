# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bounded logical COW requests against synthetic checkpoints, with no devices."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_checkpoint as cp


class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = Path(tmp.name) / 'live'
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra',
                        '-Werror', '-fno-exceptions', '-fno-rtti', '-O2',
                        HERE / 'test_live_view.cpp', '-o', cls.exe], check=True, timeout=60)

    def check(self, name):
        old = cp.fixture()
        new = cp.fixture(cp.XID+1, 2)
        # Follow the two circular queues, moving the OMAP and Data like
        # the real single-transaction writer. Preserve prior descriptors.
        nx, cpm = new[0], new[cp.DESC+2]
        struct.pack_into('<I', nx, 132, 10)
        struct.pack_into('<I', nx, 144, 5)
        for i in range(5):
            struct.pack_into('<Q', cpm, 72+40*i, cp.DATA+5+i)
        cp.seal(cpm)
        struct.pack_into('<Q', nx, 160, 110)
        new[cp.DESC+3] = cp.seal(nx).copy()
        for page, target in ((cp.OMAP, 110), (cp.LEAF, 111), (210, 211)):
            old[target] = bytes(4096)
            new[target], new[page] = new[page], old[page]
        struct.pack_into('<Q', new[110], 8, 110)
        struct.pack_into('<Q', new[110], 48, 111)
        struct.pack_into('<Q', new[111], 8, 111)
        struct.pack_into('<Q', new[111], 4032, 211)
        cp.seal(new[110])
        cp.seal(new[111])
        raw = cp.mapping()
        packet = bytearray(struct.pack('<II', len(raw), len(old)) + raw)
        for n in old:
            packet += struct.pack('<Q', cp.update.FIRST + n) + old[n] + new[n]
        subprocess.run([self.exe, name], input=packet, check=True, timeout=10)

    def test_stage_read_flush_verify_and_seal(self):
        self.check('valid')

    def test_descriptor_order_interruption_and_late_page(self):
        self.check('sequence')

    def test_read_io_and_sync_failure_are_terminal(self):
        self.check('fail')

    def test_no_isc_gpt_tail_system_or_preboot(self):
        self.check('bounds')

    def test_wrong_volume_incomplete_checkpoint_and_torn_readback(self):
        self.check('reject')


if __name__ == '__main__':
    unittest.main()
