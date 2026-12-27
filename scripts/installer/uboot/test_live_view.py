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

    @staticmethod
    def advance(step, changed, previous):
        # Rotate both circular queues. The old OMAP still describes the
        # unchanged volumes, including a prior transaction's Data version.
        xid, cursor = cp.XID+step, 2*step
        new = cp.fixture(xid, cursor)
        nx, cpm = new[0], new[cp.DESC+cursor]
        omap, leaf = cp.OMAP+10*step, cp.LEAF+10*step
        struct.pack_into('<I', nx, 132, 5*(step+1))
        struct.pack_into('<I', nx, 144, 5*step)
        for i in range(5):
            struct.pack_into('<Q', cpm, 72+40*i, cp.DATA+5*step+i)
        struct.pack_into('<Q', nx, 160, omap)
        pages = {0: cp.seal(nx), cp.DESC+cursor: cp.seal(cpm), cp.DESC+cursor+1: nx.copy()}
        struct.pack_into('<Q', new[cp.OMAP], 8, omap)
        struct.pack_into('<Q', new[cp.OMAP], 48, leaf)
        pages[omap] = cp.seal(new[cp.OMAP])
        node = new[cp.LEAF]
        struct.pack_into('<Q', node, 8, leaf)
        for slot, original in enumerate(cp.VOLUMES):
            key, value = 512+16*slot, 4048-16*slot
            if slot in changed:
                block = new[original]
                struct.pack_into('<Q', block, 16, xid)
                pages[original+step] = cp.seal(block)
                struct.pack_into('<Q', node, key, xid)
                struct.pack_into('<Q', node, value, original+step)
            else:
                for offset in (key, value):
                    node[offset:offset+8] = previous[offset:offset+8]
        pages[leaf] = cp.seal(node)
        return pages

    def check(self, name, changed=(1,), follow=None):
        old = cp.fixture()
        new = self.advance(1, changed, old[cp.LEAF])
        for n in new:
            old.setdefault(n, bytes(4096))
        raw = cp.mapping()
        packet = bytearray(struct.pack('<II', len(raw), len(old)) + raw)
        for n in old:
            packet += struct.pack('<Q', cp.update.FIRST + n) + old[n] + new.get(n, old[n])
        if follow is not None:
            for n, data in self.advance(2, follow, new[cp.LEAF+10]).items():
                packet += struct.pack('<Q', cp.update.FIRST+n) + data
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

    def test_shared_data_vm_and_both_in_one_checkpoint(self):
        for name, changed in [('data', (1,)), ('vm', (3,)), ('both', (1, 3)), ('idle', ())]:
            with self.subTest(name=name):
                self.check(name, changed)

    def test_vm_opt_in_between_checkpoints_and_empty_second_rejected(self):
        self.check('follow', follow=(3,))
        self.check('idle-follow', follow=())

    def test_reopen_only_verified_published_snapshot_and_reset_permissions(self):
        self.check('again', follow=(3,))


if __name__ == '__main__':
    unittest.main()
