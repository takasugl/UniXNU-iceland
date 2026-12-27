# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the real signed receiver against synthetic memory only."""
import copy
import ctypes as c
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import cache_native as native
import test_frozen_reader as reader
import test_frozen_store as fixtures

CHUNK = reader.fs.CHUNK
BEGIN, END = 64 << 30, 128 << 30
ROWS = (0, reader.PRIMARY, BEGIN // CHUNK - 1, END // CHUNK, reader.LAST)


class Memory:
    def __init__(self):
        self.live, self.mounted, self.detached = True, True, False
        self.blocks = {}
        self.repairs = []
        self.fail_gap = self.fail_commit = False

    def guard(self):
        return self.live

    def cache_mounted(self):
        return self.mounted

    def cache_detached(self):
        return self.detached

    def detach(self):
        self.mounted, self.detached = False, True

    @staticmethod
    def extent(at, size):
        if not (0 <= at < at + size <= reader.fs.END and size <= CHUNK and
                (at >= END or at + size <= BEGIN)):
            raise AssertionError('transfer outside signed rows')

    def read(self, at, size):
        self.extent(at, size)
        return b''.join(self.blocks.get(p, bytes(4096)) for p in range(at, at + size, 4096))

    def write(self, at, data):
        self.extent(at, len(data))
        if at == 0 and (not self.detached or self.mounted or not self.repairs):
            raise AssertionError('early publication')
        for p in range(0, len(data), 4096):
            self.blocks[at + p] = data[p:p+4096]
        return True

    def sync(self):
        return not (self.fail_commit and 0 in self.blocks)

    def zero(self, at, size, repair):
        if (not self.detached or self.mounted or type(repair) is not bool or
                not CHUNK <= at < at + size <= reader.fs.END):
            raise AssertionError('unsafe gap request')
        if repair:
            if self.fail_gap:
                return False
            self.repairs.append((at, size))
        return not any(at <= pos < at + size for pos in self.blocks)


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        root = Path(tmp.name)
        output = root / 'receiver.so'
        shared = ['-dynamiclib'] if sys.platform == 'darwin' else ['-shared', '-lcrypto']
        subprocess.run(['c++', '-std=c++20', '-Wall', '-Wextra', '-Werror', '-O2', '-fPIC',
                        '-fno-exceptions', '-fno-rtti', Path(__file__).resolve().with_name('cache_native.cpp'),
                        *shared, '-o', output], cwd=root, check=True, timeout=60)
        cls.lib = c.CDLL(str(output))
        cls.raw = fixtures.cp.mapping()
        cls.data = b''.join(bytes([1 + p % 251]) * 4096 for row in ROWS
                            for p in range(row * 32, min(row * 32 + 32, reader.fs.BLOCKS)))
        cls.header = cls.data[:4096]
        with tempfile.TemporaryDirectory() as temp:
            key = fixtures._TestKey(Path(temp))
            gen, uid, xid = fixtures.GENERATION, fixtures.IDENTITY, fixtures.cp.XID
            anchor = hashlib.sha256(key.anchor).hexdigest()
            scope = native.boot.signed.Scope(anchor, gen, uid, xid)
            manifest = key.sign(cls.raw, gen, uid)

            def proof(rows):
                index = reader.fixture(rows, pin=fixtures.PIN, identity=uid.bytes, generation=gen, xid=xid)
                return native.boot.Proof(scope, key.anchor, manifest, index, key.sign(index, gen, uid), xid)

            cls.proof = proof(ROWS)
            cls.collision = proof((0, reader.PRIMARY, BEGIN // CHUNK, reader.LAST))

    def receiver(self, io):
        r = native.Receiver(self.lib, io, self.raw, self.proof)
        self.addCleanup(r.close)
        return r

    def sealed(self, io):
        r = self.receiver(io)
        self.assertEqual(r.put(0, 2, self.data[:2 * CHUNK]), 2 * CHUNK)
        rest = self.data[2 * CHUNK:]
        self.assertEqual(r.put(2, 3, rest), len(rest))
        self.assertIs(r.seal(self.header), True)
        self.assertNotIn(0, io.blocks)
        self.assertEqual(io.repairs, [])
        return r

    def test_reject_untrusted_library_and_missing_interface(self):
        dev = Memory()
        for obj in (None, 0, self.lib._name, c.CDLL(None), object()):
            with self.assertRaises(ValueError):
                native.Receiver(obj, dev, self.raw, self.proof)
        with self.assertRaises(ValueError):
            native.Receiver(self.lib, object(), self.raw, self.proof)

    def test_verify_both_envelopes_exact_checkpoint_and_cache_exclusion(self):
        p = self.proof
        loose = p._replace(scope=p.scope._replace(minimum_xid=p.xid-1))
        native.boot.verify(self.raw, loose)
        native.boot.verify(self.raw, self.collision)
        dev = Memory()
        for bad in (None, tuple(p), loose, self.collision,
                    p._replace(index=bytearray(p.index)),
                    p._replace(manifest=fixtures.changed(p.manifest, 40)),
                    p._replace(index_manifest=fixtures.changed(p.index_manifest, 40))):
            with self.assertRaises(ValueError):
                native.Receiver(self.lib, dev, self.raw, bad)
        self.assertEqual(dev.blocks, {})

    def test_scope_digest_must_be_str_and_callback_negative_must_be_bool(self):
        class LooksEqual:
            def __eq__(self, other):
                return True
        p = self.proof
        dev = Memory()
        with self.assertRaises(ValueError):
            native.Receiver(self.lib, dev, self.raw,
                            p._replace(scope=p.scope._replace(anchor_sha256=LooksEqual())))
        dev.cache_mounted = lambda: 1
        r = self.receiver(dev)
        with self.assertRaises(ValueError):
            r.put(0, 1, self.data[:CHUNK])
        self.assertEqual(dev.blocks, {})

    def test_seal_rejects_changed_rows_or_invalid_page_without_cache_repair(self):
        for fault in ('row', 'page', 'length', 'mutable'):
            dev = Memory()
            r = self.receiver(dev)
            self.assertEqual(r.put(0, len(ROWS), self.data), len(self.data))
            if fault == 'row':
                dev.blocks[END] = bytes(4096)
            page = {'length': self.header + b'x', 'page': bytes(4096),
                    'mutable': bytearray(self.header)}.get(fault, self.header)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                r.seal(page)
            dev.detach()
            with self.assertRaises(ValueError):
                r.finish(self.header)
            self.assertEqual(dev.repairs, [])
            self.assertNotIn(0, dev.blocks)

    def test_final_page_short_batch_and_fresh_readback(self):
        dev = Memory()
        r = self.sealed(dev)
        dev.detach()
        self.assertIs(r.finish(self.header), True)
        self.assertIs(r.check(), True)
        self.assertEqual(dev.blocks[0], self.header)
        self.assertEqual(dev.blocks[reader.fs.END - 4096], self.data[-4096:])
        self.assertIn((BEGIN, END - BEGIN), dev.repairs)
        r.close()
        with self.assertRaises(ValueError):
            r.check()
        fresh = self.receiver(dev)
        self.assertIs(fresh.check(), True)
        dev.blocks[CHUNK] = b'x' * 4096
        with self.assertRaises(ValueError):
            fresh.check()

    def test_invalid_batch_latches_failure(self):
        chunk = self.data[:CHUNK]
        for bad in ((False, 1, chunk), (0, True, chunk), (1 << 64, 1, chunk),
                    (0, 1 + (1 << 64), chunk), (0, 1, bytearray(chunk)),
                    (0, 1, chunk[:-1]), (0, 1, chunk + b'x'), (0, 1025, chunk),
                    (0, 5, fixtures.changed(self.data, -1)), (1, 1, chunk)):
            dev = Memory()
            r = self.receiver(dev)
            with self.assertRaises(ValueError):
                r.put(*bad)
            with self.assertRaises(ValueError):
                r.put(0, 1, chunk)
            self.assertEqual(dev.blocks, {})

    def test_callback_results_are_exact_including_negative_predicate(self):
        def fail(*args):
            raise OSError('unavailable')

        for method, op in [('read', lambda a, n: bytes(n-1)), ('read', lambda a, n: bytearray(n)),
                           ('guard', lambda: 1), ('cache_detached', fail), ('cache_detached', lambda: 0),
                           ('cache_mounted', lambda: None),
                           ('write', lambda a, data: len(data)), ('sync', fail)]:
            with self.subTest(method=method):
                dev = Memory()
                setattr(dev, method, op)
                r = self.receiver(dev)
                with self.assertRaises(ValueError):
                    r.put(0, 1, self.data[:CHUNK])
                if method != 'sync':
                    self.assertEqual(dev.blocks, {})
                self.assertNotIn(0, dev.blocks)

    def test_bad_header_or_stale_target_never_reclaims_cache(self):
        for fault in ('mounted', 'both', 'neither', 'guard', 'row', 'short', 'wrong', 'exception'):
            dev = Memory()
            if fault == 'exception':
                def mounted():
                    if not dev.mounted:
                        raise OSError('unavailable')
                    return True
                dev.cache_mounted = mounted
            r = self.sealed(dev)
            if fault != 'mounted':
                dev.detach()
            if fault == 'both':
                dev.mounted = True
            if fault == 'neither':
                dev.detached = False
            if fault == 'guard':
                dev.live = False
            if fault == 'row':
                dev.blocks[END] = bytes(4096)
            header = {'short': self.header[:-1], 'wrong': bytes(4096)}.get(fault, self.header)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                r.finish(header)
            self.assertNotIn(0, dev.blocks)
            self.assertEqual(dev.repairs, [])

    def test_failed_gap_and_ambiguous_final_sync_require_fresh_receiver(self):
        for commit in (False, True):
            dev = Memory()
            r = self.sealed(dev)
            dev.detach()
            dev.fail_gap, dev.fail_commit = not commit, commit
            with self.assertRaises(ValueError):
                r.finish(self.header)
            with self.assertRaises(ValueError):
                r.check()
            self.assertEqual(0 in dev.blocks, commit)
            if commit:
                self.assertIs(self.receiver(dev).check(), True)

    def test_reentry_cannot_close_or_duplicate_receiver(self):
        dev = Memory()
        dev.guard = lambda: r.close()
        r = self.receiver(dev)
        with self.assertRaises(ValueError):
            copy.copy(r)
        with self.assertRaises(ValueError):
            r.put(0, 1, self.data[:CHUNK])
        self.assertEqual(dev.blocks, {})


if __name__ == '__main__':
    unittest.main()
