# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Readback after simulated activation, using the signed cache fixture."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cache_inspect as audit
import test_cache_install as install


class Inspect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = install.fixtures.Placement
        fixture.setUpClass()
        cls.addClassCleanup(fixture.doClassCleanups)
        cls.src = fixture.source
        cls.args = dict(raw=fixture.raw, proof=fixture.proof, lib=install.compile_library(fixture.scratch),
                        scope=fixture.proof.scope._replace(),
                        index_sha384=hashlib.sha384(fixture.proof.index).hexdigest())

    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'clone'
        with self.src.open('rb') as source, self.path.open('xb') as dest:
            dest.truncate(install.store.STORE_BYTES)
            for at, data in install.store._chunks(source.fileno(), 0, install.fs.END):
                dest.seek(at)
                dest.write(data)
            dest.seek(install.fs.END)
            dest.write(b'unknown tail')

    def refused(self, **changed):
        with self.assertRaises(audit.Unconfirmed):
            audit.check(self.path, **(self.args | changed))

    def test_interruption_before_and_after_header(self):
        for fault in ('detach', 'sync'):
            with self.subTest(fault=fault), tempfile.TemporaryFile() as tmp:
                fd = tmp.fileno()
                os.ftruncate(fd, install.stage.gpt.DISK_BYTES)
                io = install.Target(fd, fault)
                def source():
                    return io.acquire(self.src, self.args['raw'], self.args['proof'])
                with self.assertRaises((InterruptedError, ValueError)):
                    install.flow.transfer(source, io, self.args['lib'])
                self.assertEqual(io.activated, fault == 'sync')
                with self.path.open('wb') as dest:
                    dest.truncate(install.store.STORE_BYTES)
                    for at, data in install.store._chunks(fd, install.ROOT, install.STOP):
                        dest.seek(at-install.ROOT)
                        dest.write(data)
                if io.activated:
                    self.assertTrue(audit.check(self.path, **self.args)['store_checked'])
                else:
                    self.refused()

    def test_confirmed_after_lost_receipt(self):
        before = self.path.stat()
        read, calls = os.pread, []
        def read_only(fd, n, at):
            calls.append((at, n))
            return read(fd, n, at)
        with patch.object(os, 'pread', side_effect=read_only), patch.object(os, 'pwrite') as write:
            result = audit.check(self.path, **self.args)
            write.assert_not_called()
        self.assertTrue(result['store_checked'])
        self.assertFalse(result['boot_authorized'])
        self.assertEqual(result['index_sha384'], self.args['index_sha384'])
        self.assertEqual(before.st_mtime_ns, self.path.stat().st_mtime_ns)
        self.assertTrue(calls and all(0 <= at < at+n <= install.fs.END for at,n in calls))

    def test_wrong_external_record_or_signed_inputs(self):
        p = self.args['proof']
        s = self.args['scope']
        for field, bad in [('scope', s._replace(generation=s.generation+1)),
                           ('scope', s._replace(minimum_xid=p.xid-1)),
                           ('scope', s._replace(anchor_sha256='f'*64)),
                           ('proof', p._replace(index=p.index[:-1])),
                           ('proof', p._replace(index_manifest=b'')),
                           ('proof', p._replace(manifest=b'')),
                           ('raw', self.args['raw']+b'x'), ('lib', None), ('index_sha384', '0'*96)]:
            with self.subTest(field=field):
                self.refused(**{field: bad})

    def test_blank_torn_header_changed_row_and_dirty_cache(self):
        with self.path.open('r+b', buffering=0) as target:
            for at, n in ((0,4096), (16,1), (4096,1), (install.fs.END-1,1),
                          (install.flow.START+4096,1), (install.flow.STOP-1,1)):
                with self.subTest(at=at):
                    before = os.pread(target.fileno(), n, at)
                    changed = bytes(n) if n == 4096 else bytes([before[0]^1])
                    os.pwrite(target.fileno(), changed, at)
                    self.refused()
                    self.assertEqual(os.pread(target.fileno(), n, at), changed)
                    os.pwrite(target.fileno(), before, at)

    def test_incomplete_read_or_source_change(self):
        read = os.pread
        def short(fd, n, at):
            return read(fd, n-1 if n == install.fs.CHUNK else n, at)
        with patch.object(os, 'pread', side_effect=short):
            self.refused()
        def replace(fd, n, at):
            if n == install.fs.CHUNK and self.path.exists():
                self.path.rename(self.path.with_suffix('.other'))
            return read(fd, n, at)
        with patch.object(os, 'pread', side_effect=replace):
            self.refused()

    def test_incorrect_length_and_aliases(self):
        alias = self.path.with_suffix('.alias')
        alias.hardlink_to(self.path)
        self.refused()
        self.path.unlink()
        self.path.symlink_to(alias)
        self.refused()
        self.path.unlink()
        self.path.touch()
        self.refused()


if __name__ == '__main__':
    unittest.main()
