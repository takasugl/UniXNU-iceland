# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic sparse file tests only. No device, reference disk or persistent keys."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import frozen_store as fs
import test_checkpoint as cp
from test_signed_map import _TestKey, changed

GENERATION = 9
IDENTITY = uuid.UUID(int=1)
PIN = hashlib.sha384(cp.mapping()).digest()
STORE = fs.store
PRIMARY = fs.BASE // 32


def synthetic(path):
    # Allocate a few small regions, including one split chunk and one
    # nonzero byte immediately outside the last indexed physical page.
    with path.open('xb') as f:
        f.truncate(STORE.STORE_BYTES)
        f.write(STORE.store_header(STORE.PAGES, 1))
        f.seek(4096 + cp.update.FIRST // 8)
        f.write(bytes([1 << (cp.update.FIRST % 8)]))
        f.seek(128 * fs.CHUNK)
        f.write(b'a')
        f.seek(128 * fs.CHUNK + 24*4096)
        f.write(b'b')
        f.seek(130 * fs.CHUNK)
        f.write(bytes(fs.CHUNK))
        f.seek(fs.BASE * 4096)
        f.write(cp.fixture()[0])
        f.seek(fs.END-1)
        f.write(b'xy')


def build(path):
    return fs.build(path, PIN, GENERATION, IDENTITY, cp.XID)


class FrozenStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.key = _TestKey(cls.root)
        path = cls.root / 'many'
        synthetic(path)
        with path.open('r+b') as f:
            for i in range(150):
                f.seek((256+i)*fs.CHUNK)
                f.write(b'chunk')
        cls.raw = build(path)
        cls.manifest = cls.key.sign(cls.raw, GENERATION, IDENTITY)
        cls.args = (cls.raw, cls.manifest, cls.key.anchor, GENERATION, IDENTITY, cp.XID, PIN)

    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(dir=self.root))
        self.path = Path(tmp) / 'sparse'
        synthetic(self.path)

    def test_exact_physical_ranges(self):
        read = STORE._read

        def bounded(fd, pos, n):
            self.assertTrue(0 <= pos < pos+n <= fs.END and n <= 32*4096)
            return read(fd, pos, n)

        before = STORE._stamp(self.path.stat())
        with patch.object(STORE, '_read', bounded):
            raw = build(self.path)
        self.assertEqual(STORE._stamp(self.path.stat()), before)
        self.assertEqual((fs.HEADER.size, fs.ENTRY.size), (112, 56))
        self.assertEqual(fs.HEADER.unpack_from(raw), (b'ICESTR01', 1, 32, 78383449, GENERATION,
                                                    cp.XID, IDENTITY.bytes, PIN, 4))
        rows = list(fs.ENTRY.iter_unpack(raw[112:]))
        self.assertEqual([i for i, _ in rows], [0, 128, 8274, 2449482])
        with self.path.open('rb', buffering=0) as f:
            for i, digest in rows:
                f.seek(i*fs.CHUNK)
                data = f.read(25*4096 if i == 2449482 else fs.CHUNK)
                self.assertEqual(hashlib.sha384(data).digest(), digest)
        with self.path.open('r+b') as f:
            f.seek(fs.END)
            f.write(b'z')
        self.assertEqual(build(self.path), raw)
        with self.path.open('r+b') as f:
            f.seek(130*fs.CHUNK+17)
            f.write(b'z')
        self.assertNotEqual(build(self.path), raw)

    def test_source_constraints(self):
        alias = self.path.with_suffix('.link')
        alias.symlink_to(self.path)
        with self.assertRaises(ValueError):
            build(alias)
        alias.unlink()
        alias.hardlink_to(self.path)
        with self.assertRaises(ValueError):
            build(self.path)
        alias.unlink()
        with self.path.open('r+b') as f:
            f.truncate(fs.END)
        with self.assertRaises(ValueError):
            build(self.path)

    def test_incomplete_or_changed_source(self):
        extents = STORE._extents

        def change(fd, start, end):
            yield from extents(fd, start, end)
            with self.path.open('r+b') as f:
                f.seek(128*fs.CHUNK)
                f.write(b'different')

        with patch.object(STORE, '_extents', change), self.assertRaisesRegex(ValueError, 'changed'):
            build(self.path)
        for extent in ((0, 4096), (fs.BASE*4096, (fs.BASE+1)*4096)):
            with patch.object(STORE, '_extents', return_value=[extent]), self.assertRaises(ValueError):
                build(self.path)

    def test_checkpoint_mismatch(self):
        for identity, xid in ((uuid.uuid4(), cp.XID), (IDENTITY, cp.XID+1)):
            with self.assertRaisesRegex(ValueError, 'physical checkpoint'):
                fs.build(self.path, PIN, GENERATION, identity, xid)
        with self.path.open('r+b') as f:
            f.write(b'wrong')
        with self.assertRaisesRegex(ValueError, 'store header'):
            build(self.path)

    def test_all_blocks_including_short_last(self):
        self.assertEqual(fs.verify(*self.args), hashlib.sha384(self.raw).digest())
        self.assertTrue(8192 < len(self.raw) < 12288)
        for i, offset in enumerate((120, 4096, len(self.raw)-1)):
            with self.assertRaisesRegex(ValueError, f'block {i}'):
                fs.verify(changed(self.raw, offset), *self.args[1:])

    def test_mismatched_scope_and_envelope(self):
        blob = self.manifest
        invalid = ([self.raw[:-1], self.raw+bytes(56), changed(self.raw, 0), bytearray(self.raw)],
                   [blob[:544], blob+b'x', changed(blob, 160), changed(blob, -1), bytearray(blob)],
                   [self.key.anchor[:-1], changed(self.key.anchor, 10)],
                   [GENERATION-1, GENERATION+1, True, 0, 1 << 64],
                   [uuid.uuid4(), uuid.UUID(int=0), IDENTITY.bytes],
                   [cp.XID+1, 0, (1 << 64)-1, True],
                   [bytes(48), changed(PIN, 0), PIN[:-1], bytearray(PIN)])
        for i, values in enumerate(invalid):
            for j, value in enumerate(values):
                with self.subTest(arg=i, case=j), self.assertRaises(ValueError):
                    fs.verify(*self.args[:i], value, *self.args[i+1:])
        for gen, identity in ((GENERATION+1, IDENTITY), (GENERATION, uuid.uuid4())):
            wrong = self.key.sign(self.raw, gen, identity)
            with self.assertRaisesRegex(ValueError, 'metadata mismatch'):
                fs.verify(self.raw, wrong, *self.args[2:])

    def test_inconsistent_signed_image_digest(self):
        header = changed(self.manifest[:160], 56)
        sig = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', self.key.private],
                                      input=header, timeout=15)
        with self.assertRaisesRegex(ValueError, 'image digest'):
            fs.verify(self.raw, header+sig+self.manifest[544:], *self.args[2:])

    def test_signed_invalid_entries(self):
        raw = build(self.path)
        for pos, index, digest in ((0, 1, PIN), (1, 0, PIN), (1, 9999, PIN),
                                   (2, PRIMARY+1, PIN), (3, fs.CHUNKS, PIN),
                                   (1, 128, bytes(48)), (1, 128, fs.ZERO_HASH),
                                   (3, fs.CHUNKS-1, fs.LAST_ZERO_HASH)):
            malformed = bytearray(raw)
            fs.ENTRY.pack_into(malformed, 112+pos*56, index, digest)
            invalid = bytes(malformed)
            signed = self.key.sign(invalid, GENERATION, IDENTITY)
            with self.subTest(pos=pos, index=index), self.assertRaises(ValueError):
                fs.verify(invalid, signed, *self.args[2:])


if __name__ == '__main__':
    unittest.main()
