# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Only a synthetic range index and in-memory reservation tickets."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_volume_map as maps


class BatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.exe = Path(temp.name) / 'batch'
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra',
                        '-Werror', '-fno-exceptions', '-fno-rtti', '-pthread', HERE / 'test_write_batch.cpp',
                        *libs, '-o', cls.exe], cwd=temp.name, check=True, timeout=60)
        data = maps.fixture(system=((100, 2),), preboot=((200, 3),), root=100, cache=200)
        cls.vector = hashlib.sha384(data).digest() + data

    def check(self, case):
        subprocess.run([self.exe, case], input=self.vector, cwd=self.exe.parent, check=True, timeout=20)

    def test_disk_and_protected_boundaries(self):
        self.check('ranges')

    def test_budget_and_table(self):
        self.check('capacity')

    def test_inflight_intersections(self):
        self.check('overlap')

    def test_replay_and_address_reuse(self):
        self.check('tickets')

    def test_seal_and_rejection(self):
        self.check('state')

    def test_concurrent_staging(self):
        self.check('threads')


if __name__ == '__main__':
    unittest.main()
