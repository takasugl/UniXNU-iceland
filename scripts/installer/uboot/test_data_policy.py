# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Use small synthetic DBRDISK1 files only. No real user data or storage access."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import make_data_policy as policy
import iceland_clean as clean
import iceland_layout as layout
from iceland_probe import digest
from test_iceland_clean import seed


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.seed = seed(1)
        self.sid = layout.packed.seed_identity(*layout.packed.regions(self.seed))
        self.source = self.folder / 'BASE.dbr'
        self.source.write_bytes(self.seed)
        self.out = self.folder / 'IcelandDataPolicy.h'

    def test_private_new_header_and_fresh_identity(self):
        policy.generate(self.source, self.out)
        header = self.out.read_bytes()
        self.assertEqual(header, policy.render(self.seed))
        self.assertNotEqual(header, policy.render(seed(2)))
        self.assertFalse(self.out.stat().st_mode & 0o077)
        for name in (b'kOld', b'33554432', b'@SEED', b'@ROOT'):
            self.assertNotIn(name, header)
        with self.assertRaises(ValueError):
            policy.generate(self.source, self.out)
        self.assertEqual(self.out.read_bytes(), header)

    def test_wrong_geometry_legacy_or_damaged_seed(self):
        wrong = bytearray(self.seed)
        struct.pack_into('<Q', wrong, 16, 128 << 30)
        for blob in (bytes(wrong), self.seed[:-1], self.seed[:90] + b'x' + self.seed[91:]):
            with self.assertRaises(ValueError):
                policy.render(blob)
        with patch.object(layout, 'SEED_ID', self.sid), self.assertRaises(ValueError):
            policy.render(self.seed)
        link = self.folder / 'alias.dbr'
        link.symlink_to(self.source)
        with self.assertRaises(ValueError):
            policy.generate(link, self.out)
        self.assertFalse(self.out.exists())

    def test_modified_template_rejected(self):
        altered = self.folder / 'changed.h.in'
        altered.write_bytes(policy.TEMPLATE.read_bytes().replace(b'return 0;', b'return 1;'))
        self.assertNotEqual(digest(altered.read_bytes()), policy.TEMPLATE_SHA256)
        with patch.object(policy, 'TEMPLATE', altered), self.assertRaises(ValueError):
            policy.generate(self.source, self.out)
        self.assertFalse(self.out.exists())

    def test_real_cpp_overlay(self):
        # Use the same upstream implementation as the reviewed storage driver.
        ram = layout.CORE / 'drivers' / 'RamBlock'
        self.assertEqual(digest((ram / 'PersistOverlay.h').read_bytes()),
                         '090b8e97cfc056619ab8621d8f4b5e7e20025753d29f958a42a4cdaf0b832b2d')
        subprocess.run([sys.executable, '-B', HERE / 'make_data_policy.py',
                        '--seed', self.source, '--output', self.out], check=True)
        values = dict(fixtureSeed=bytes.fromhex(self.sid), fixtureRoot=clean.root_header()[-32:],
                      fixtureHeader=clean._header(self.sid), otherSeed=bytes.fromhex(clean._unpack(seed(2))[0]))
        (self.folder / 'fixture.h').write_text(''.join(
            'constexpr uint8_t %s[%d] = {%s};\n' % (name, len(value), ','.join(map(str, value)))
            for name, value in values.items()))
        command = [os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra',
                   '-Werror', '-fno-rtti', '-fno-exceptions', '-I', self.folder, '-I', ram,
                   HERE / 'test_data_policy.cpp', '-o', self.folder / 'test']
        subprocess.run(command, check=True)
        subprocess.run([self.folder / 'test'], check=True, timeout=30)


if __name__ == '__main__':
    unittest.main()
