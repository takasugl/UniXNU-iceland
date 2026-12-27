# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Only synthetic ICESTR01 rows. No external storage or account inputs."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import test_frozen_reader as fixture

BEGIN = (64 << 30) // fixture.fs.CHUNK
END = (128 << 30) // fixture.fs.CHUNK


class CacheStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.exe = Path(work.name) / 'stage'
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-fno-rtti', '-fno-exceptions',
                        '-Wall', '-Wextra', '-Werror', Path(__file__).with_suffix('.cpp'), *libs,
                        '-o', cls.exe], check=True, timeout=60)

    def replay(self, *modes, middle=BEGIN-1):
        rows = (0, fixture.PRIMARY, middle, END, fixture.LAST)
        index = fixture.fixture(rows)
        payload = b''.join(bytes([1+p % 251])*4096 for i in rows
                           for p in range(i*32, min(i*32+32, fixture.fs.BLOCKS)))
        packet = fixture.PIN + fixture.ID + hashlib.sha384(index).digest() + index + payload
        for mode in modes:
            with self.subTest(mode=mode, middle=middle):
                subprocess.run([self.exe, mode], input=packet, check=True, timeout=15)

    def test_cache_collisions_even_for_trusted_indices(self):
        for position in (BEGIN, (BEGIN+END)//2, END-1):
            self.replay('collision', middle=position)

    def test_transport_while_cache_is_mounted(self):
        self.replay('bad-pin', 'bad-data', 'wrong-phase', 'forged-offset', 'failure',
                    'skip', 'missing', 'unsealed', 'readback', 'bad-head', 'alias', 'interrupted', 'stale')

    def test_recheck_target_before_reclaim(self):
        self.replay('still-mounted', 'ambiguous', 'not-detached', 'changed-target',
                    'revoked', 'changed-row', 'changed-index', 'remounted', 'write-after-seal', 'ambiguous-detach')

    def test_finish_and_independent_readback(self):
        self.replay('valid', 'gap-failure', 'final-sync', 'late-revoke', 'torn-header')


if __name__ == '__main__':
    unittest.main()
