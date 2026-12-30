# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the freestanding sensor filesystem tests against synthetic files only."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class SensorFilesystem(unittest.TestCase):
    def test_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'test_vfs'
            for lang, standard, compiler in [('c', 'c11', os.environ.get('CC', 'cc')),
                                              ('c++', 'c++17', os.environ.get('CXX', 'c++'))]:
                with self.subTest(language=standard):
                    subprocess.run([compiler, '-x', lang, '-std=' + standard, '-O2',
                                    '-Wall', '-Wextra', '-Werror', '-Wframe-larger-than=1024',
                                    Path(__file__).with_suffix('.c'), '-o', exe], check=True)
                    subprocess.run([exe], check=True)


if __name__ == '__main__':
    unittest.main()
