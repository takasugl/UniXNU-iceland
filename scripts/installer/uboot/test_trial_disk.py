# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Sector I/O through the volatile trial, without a block device."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import test_checkpoint as cp


class TrialDiskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = Path(tmp.name) / 'trial'
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall',
                        '-Wextra', '-Werror', '-fno-exceptions', '-fno-rtti',
                        Path(__file__).resolve().with_suffix('.cpp'), '-o', cls.exe],
                       check=True, timeout=60)
        pages = cp.fixture()
        raw = cp.mapping()
        cls.packet = struct.pack('<II', len(raw), len(pages)) + raw + b''.join(
            struct.pack('<Q', cp.update.FIRST+i) + page for i, page in pages.items())

    def run_mode(self, *names):
        for name in names:
            with self.subTest(mode=name):
                subprocess.run([self.exe, name], input=self.packet, check=True, timeout=15)

    def test_partial_sector_across_two_sparse_pages(self):
        self.run_mode('partial', 'rewrite')

    def test_protected_volume_and_disk_boundaries(self):
        self.run_mode('system', 'preboot', 'isc', 'gpt', 'span', 'end', 'wrap', 'zero', 'large')

    def test_contiguous_reads_split_at_delta_and_metadata_is_cow(self):
        self.run_mode('bulk', 'bulk-error', 'old-metadata', 'live-omap')

    def test_revoke_and_failed_flush(self):
        self.run_mode('early', 'exhaust', 'lower', 'abort', 'torn', 'alias', 'duplicate')


if __name__ == '__main__':
    unittest.main()
