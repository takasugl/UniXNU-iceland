# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the physical reader, resumed overlay and full four-volume audit.

run() consumes immutable bytes already authenticated by the caller. The two
hashes in the test protocol only bind those same bytes across the pipe.
"""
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

HERE = Path(__file__).resolve().parent
store = fs.store


def _binary(folder, *, indexed=False):
    exe = Path(folder) / ('indexed-audit' if indexed else 'frozen-audit')
    libs = [] if sys.platform == 'darwin' else ['-lcrypto']
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-fno-exceptions', '-fno-rtti', '-I', disk.CORE / 'drivers/RamBlock',
                    *(['-DICELAND_INDEXED_TRIAL'] if indexed else []),
                    HERE / 'test_frozen_audit.cpp', *libs, '-o', exe], cwd=folder, check=True, timeout=60)
    return exe


def _invoke(exe, installed, raw, index, identity, generation, xid, fault=fs.BLOCKS, *, indexed=False):
    if (type(raw) is not bytes or not 272 <= len(raw) <= fs.signed_map.MAX_MAP or
            type(index) is not bytes or not 224 <= len(index) <= fs.MAX_INDEX):
        raise ValueError('invalid frozen inputs')
    pin = hashlib.sha384(raw).digest()
    fs._scope(pin, generation, identity, xid)
    header = struct.pack('<Q48s48s16sQQQQ', fault, hashlib.sha384(index).digest(), pin,
                         identity.bytes, generation, xid, len(raw), len(index))
    with store._source(installed, store.STORE_BYTES) as (fd, _):
        result = subprocess.run([exe, str(fd)], cwd=exe.parent, input=b''.join((header, raw, index)),
                                pass_fds=(fd,), stdout=subprocess.PIPE, timeout=1200)
    expected = b'indexed metadata verified\n' if indexed else b'frozen audit complete\n'
    if result.returncode != 0 or result.stdout != expected:
        if result.returncode != 1:
            result.check_returncode()
            raise ValueError('unexpected audit reply')
        raise ValueError('frozen audit rejected: ' + result.stdout.decode('ascii').strip())


def run(installed: Path, raw: bytes, index: bytes, identity: uuid.UUID, generation: int, xid: int) -> None:
    """Read an unmounted clone. The caller must verify both signatures first."""
    with tempfile.TemporaryDirectory() as folder:
        _invoke(_binary(folder), installed, raw, index, identity, generation, xid)


class FrozenAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cls.exe = _binary(root)
        cls.installed = root / 'synthetic.store'
        cls.identity, cls.generation = uuid.UUID(int=1), 13
        pages = cp.fixture()
        pages[400] = b'p'*4096
        fixture = disk.fixture()[32+4096:]
        logical = root / 'synthetic.logical'
        with logical.open('xb') as f:
            f.truncate(store.DISK_BYTES)
            for n, page in enumerate((0, store.PAGES-5, store.PAGES-1, 256)):
                f.seek(page*4096)
                f.write(fixture[n*4096:(n+1)*4096])
            for page, data in pages.items():
                if data != store.ZERO:
                    f.seek((cp.update.FIRST+page)*4096)
                    f.write(data)
        store.build(logical, cls.installed)
        cls.raw = cp.maps.HEADER + b''.join(
            cp.maps.entry(slot, cp.VOLUMES[slot], [(cp.VOLUMES[slot], 1)] + ([(400, 2)] if slot else []),
                          lambda start, n: b''.join(pages.get(p, store.ZERO) for p in range(start, start+n)))
            for slot in (0, 2))
        cls.index = fs.build(cls.installed, hashlib.sha384(cls.raw).digest(),
                             cls.generation, cls.identity, cp.XID)
        cls.args = (cls.installed, cls.raw, cls.index, cls.identity, cls.generation, cp.XID)

    def test_indexed_checkpoint_and_first_access(self):
        exe = _binary(self.exe.parent, indexed=True)
        _invoke(exe, *self.args, indexed=True)
        for block, where in ((64, 'overlay'), (2392, 'overlay'), (fs.BASE, 'resume'),
                             (fs.BASE+cp.DESC, 'checkpoint-before'), (fs.BASE+400, 'deferred')):
            with self.subTest(block=block), self.assertRaisesRegex(ValueError, where+'$'):
                _invoke(exe, *self.args, fault=block, indexed=True)
        with self.assertRaisesRegex(ValueError, 'index$'):
            _invoke(exe, *self.args[:-1], cp.XID+1, indexed=True)
        table = bytearray(self.index)
        struct.pack_into('<Q', table, 32, cp.XID+1)
        with self.assertRaisesRegex(ValueError, 'checkpoint-before$'):
            _invoke(exe, self.installed, self.raw, bytes(table), self.identity,
                    self.generation, cp.XID+1, indexed=True)

    def test_full_flow(self):
        stamp = store._stamp(self.installed.stat())
        run(*self.args)
        self.assertEqual(stamp, store._stamp(self.installed.stat()))

    def test_reject_physical_faults(self):
        # Each mutation is made only in a private read buffer. Block 64 is
        # omitted from the index and must still read as authenticated zeros.
        self.assertNotIn(64 // 32, (i for i, _ in fs.ENTRY.iter_unpack(self.index[112:])))
        for block, where in ((64, 'overlay'), (2392, 'overlay'), (fs.BASE, 'resume'),
                             (fs.BASE+cp.DESC, 'checkpoint-before'), (fs.BASE+400, 'contents')):
            with self.subTest(block=block), self.assertRaisesRegex(ValueError, where+'$'):
                _invoke(self.exe, *self.args, fault=block)
        _invoke(self.exe, *self.args)

    def test_wrong_scope(self):
        for identity, generation, xid in ((uuid.uuid4(), self.generation, cp.XID),
                                          (self.identity, self.generation+1, cp.XID),
                                          (self.identity, self.generation, cp.XID+1)):
            with self.assertRaisesRegex(ValueError, 'index$'):
                _invoke(self.exe, self.installed, self.raw, self.index, identity, generation, xid)
        # A matching table pin alone cannot replace the snapshot check.
        table = bytearray(self.index)
        struct.pack_into('<Q', table, 32, cp.XID+1)
        with self.assertRaisesRegex(ValueError, 'scope$'):
            _invoke(self.exe, self.installed, self.raw, bytes(table), self.identity, self.generation, cp.XID+1)

    def test_volume_digest_still_required(self):
        wrong = bytearray(self.raw)
        wrong[32+56] ^= 1
        with self.assertRaisesRegex(ValueError, 'index$'):
            _invoke(self.exe, self.installed, bytes(wrong), self.index, *self.args[3:])
        table = bytearray(self.index)
        table[56:104] = hashlib.sha384(wrong).digest()
        with self.assertRaisesRegex(ValueError, 'contents$'):
            _invoke(self.exe, self.installed, bytes(wrong), bytes(table), *self.args[3:])


if __name__ == '__main__':
    unittest.main()
