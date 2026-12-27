# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only driver tests using generated pages and an independent manifest calculation."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

import frozen_store as fs
import test_checkpoint as cp
import test_system_disk as disk


def fixture():
    # Sparse physical pages only. Use the same synthetic GPT, ISC and APFS
    # checkpoint as the other host tests. Never open a disk or create a key.
    raw = cp.mapping()
    pin = hashlib.sha384(raw).digest()
    container = uuid.UUID(int=1).bytes
    gpt = disk.fixture()[32+4096:]
    logical = {b: gpt[i*4096:(i+1)*4096] for i, b in enumerate(
        (0, cp.store.PAGES-5, cp.store.PAGES-1, 256))}
    logical.update((cp.update.FIRST+b, p) for b, p in cp.fixture().items() if any(p))
    pages = {0: cp.store.store_header(cp.store.PAGES, len(logical))}
    for n, data in logical.items():
        pages[cp.store.PAYLOAD_OFFSET//4096+n] = data
        bits = pages.setdefault(1+n//32768, bytearray(4096))
        bits[n//8 % 4096] |= 1 << (n % 8)

    chunks = sorted({n//32 for n in pages})
    table = fs.HEADER.pack(b'ICESTR01', 1, 32, fs.BLOCKS, 13, cp.XID, container, pin, len(chunks))
    for chunk in chunks:
        end = min((chunk+1)*32, fs.BLOCKS)
        blocks = b''.join(pages.get(i, cp.store.ZERO) for i in range(chunk*32, end))
        table += fs.ENTRY.pack(chunk, hashlib.sha384(blocks).digest())
    digest = hashlib.sha384(table).digest()

    # These values are trusted only by the unit-test executable.
    def array(name, data):
        return 'static const uint8_t ' + name + '[] = {' + ','.join(map(str, data)) + '};\n'

    header = (array('frozenTable', table) + array('frozenDigest', digest) +
              array('frozenContainer', container) + array('iceland_audit_pin', pin) +
              'static constexpr size_t frozenSize = sizeof(frozenTable);\n' +
              f'static constexpr uint64_t frozenGeneration = 13, frozenXid = {cp.XID};\n')
    stream = struct.pack('<II', len(raw), len(pages)) + raw
    for n, data in sorted(pages.items()):
        stream += struct.pack('<Q', n) + data
    for name, role in cp.volume.ROLES['main']:
        identity = cp.volume.IDS[name]
        stream += identity.encode('ascii') + b'\0'
        stream += hashlib.sha384(b'OPD2513.FrozenVolume.v1\0' + bytes([role]) +
                                 uuid.UUID(identity).bytes + pin + digest).digest()
    return header, stream


class FrozenDriver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.exe = root / 'driver'
        header, cls.stream = fixture()
        (root / 'PrivateFrozen.h').write_text(header)
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-Wall', '-Wextra', '-Werror',
                        '-O2', '-fno-exceptions', '-fno-rtti', '-I', root, '-I', disk.CORE / 'drivers/RamBlock',
                        Path(__file__).resolve().with_suffix('.cpp'), *libs, '-o', cls.exe],
                       cwd=root, timeout=60, check=True)

    def cases(self, *modes):
        for mode in modes:
            with self.subTest(mode=mode):
                subprocess.run([self.exe, mode], cwd=self.exe.parent, input=self.stream, check=True, timeout=15)

    def test_manifest_and_resolve_require_explicit_system_role(self):
        self.cases('root')

    def test_four_roles_and_measured_manifests(self):
        self.cases('roles')

    def test_lookup_validation_and_clear_outputs(self):
        self.cases('lookup')

    def test_loss_or_replacement_retires_snapshot(self):
        self.cases('lost', 'foreign', 'renumbered', 'unmatched', 'wrong-owner')

    def test_revocation_during_registry_walk(self):
        self.cases('stop', 'stop-manifest', 'stop-resolve')

    def test_read_faults_and_write_attempts(self):
        self.cases('io', 'corrupt', 'hole', 'range', 'write', 'repeat-header')


if __name__ == '__main__':
    unittest.main()
