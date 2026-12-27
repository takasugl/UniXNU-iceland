# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline binding, replacement and stop tests. No USB or system disk access."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class Binding(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.exe = Path(work.name) / 'binding'
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-fno-exceptions', '-fno-rtti', Path(__file__).resolve().with_suffix('.cpp'),
                        '-o', cls.exe], cwd=work.name, check=True, timeout=60)

    def run_case(self, name):
        subprocess.run([self.exe, name], check=True, timeout=5)

    def test_provider_lifetime(self):
        self.run_case('normal')

    def test_role_requests(self):
        self.run_case('request')

    def test_foreign_or_ambiguous(self):
        self.run_case('invalid')

    def test_replacement_revokes_all_roles(self):
        self.run_case('change')


if __name__ == '__main__':
    unittest.main()
