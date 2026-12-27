# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic authenticated read session and media changes."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import frozen_store as fs

HERE = Path(__file__).resolve().parent


class Session(unittest.TestCase):
    def test_read_and_role_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'lifecycle'
            libs = [] if sys.platform == 'darwin' else ['-lcrypto']
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra',
                            '-Werror', '-fno-exceptions', '-fno-rtti', HERE/'test_frozen_session.cpp',
                            *libs, '-o', exe], cwd=tmp, check=True, timeout=60)
            pin = hashlib.sha384(b'synthetic index').digest()
            table = fs.HEADER.pack(b'ICESTR01', 1, 32, fs.BLOCKS, 5, 13, b'\x01'+bytes(15), pin, 2)
            table += fs.ENTRY.pack(0, hashlib.sha384(b'*'+bytes(fs.CHUNK-1)).digest())
            table += fs.ENTRY.pack(fs.BASE//32, hashlib.sha384(b'x'*fs.CHUNK).digest())
            packet = hashlib.sha384(table).digest()+pin+table
            subprocess.run([exe], input=packet, cwd=tmp, check=True, timeout=15)


if __name__ == '__main__':
    unittest.main()
