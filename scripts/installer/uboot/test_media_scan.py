# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Standalone IORegistry simulation. Never touches IOKit or the actual registry."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class MediaScanTest(unittest.TestCase):
    def test_snapshots(self):
        here = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            # Test doubles are declared by the C++ harness before the real header.
            for name in ('IOKit/IOBSD', 'IOKit/IOService', 'sys/param',
                         *('libkern/c++/OS' + cls for cls in ('Dictionary', 'Iterator', 'Number', 'String'))):
                h = tmp / (name + '.h')
                h.parent.mkdir(parents=True, exist_ok=True)
                h.touch()
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Werror', '-Wall', '-Wextra',
                            '-I', tmp, here / 'test_media_scan.cpp', '-o', tmp / 'simulate'],
                           cwd=tmp, check=True, timeout=60)
            subprocess.run([tmp / 'simulate'], cwd=tmp, check=True, timeout=20)


if __name__ == '__main__':
    unittest.main()
