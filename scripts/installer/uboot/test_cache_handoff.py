# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the signed handoff with synthetic source data and no device."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cache_handoff as app
import test_frozen_stage as fixtures
from test_frozen_store import _TestKey


class Handoff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Placement = fixtures.Placement
        Placement.setUpClass()
        cls.addClassCleanup(Placement.doClassCleanups)
        cls.raw, cls.proof, cls.src = Placement.raw, Placement.proof, Placement.source

    def setUp(self):
        self.log = []
        self.fault = None
        self.mounted = False
        self.lib = object()
        self.confirmed = object()

    @contextmanager
    def acquire(self):
        self.log.append('mounted')
        self.mounted = True
        try:
            yield self.src, self.raw, self.proof
        finally:
            self.log.append('release')
            if self.fault == 'unmount':
                raise InterruptedError()
            self.mounted = self.fault == 'attached'

    def guard(self):
        return self.fault != 'guard' and not (self.fault == 'changed' and 'release' in self.log)

    def cache_mounted(self):
        return self.mounted

    def cache_detached(self):
        return not self.mounted

    def receiver(self, lib, io, raw, proof):
        self.assertIs(lib, self.lib)
        self.assertIs(io, self)
        self.assertEqual((raw, proof), (self.raw, self.proof))
        self.log.append('receiver')
        self.header = None
        self.next = 0
        return self

    def put(self, first, count, data):
        self.assertTrue(self.mounted)
        self.assertEqual(first, self.next)
        self.next += count
        if not first:
            self.header = data[:4096]
        self.log.append('put')
        return 0 if self.fault == 'put' else len(data)

    def seal(self, page):
        self.assertEqual(page, self.header)
        self.assertTrue(self.mounted)
        self.log.append('seal')
        return self.fault != 'seal'

    def finish(self, page):
        self.assertFalse(self.mounted)
        self.assertEqual(page, self.header)
        self.log.append('finish')
        return self.fault != 'finish'

    def check(self):
        self.assertFalse(self.mounted)
        self.log.append('check')
        return self.fault != 'check'

    def close(self):
        self.log.append('close')

    def transfer(self):
        return app.transfer(self.acquire, self, self.lib, receiver=self.receiver, limit=1)

    def test_success(self):
        result = self.transfer()
        self.assertEqual(result['chunks'], self.next)
        self.assertGreater(self.next, 1)
        self.assertFalse(result['boot_authorized'])
        self.assertEqual(self.log, ['mounted','receiver'] + ['put']*self.next +
                         ['seal','release','finish','check','close'])

    def test_stop_at_each_boundary(self):
        for failure in ('guard','put','seal','unmount','attached','changed','finish','check'):
            self.log = []
            self.fault = failure
            self.mounted = False
            with self.subTest(failure=failure), self.assertRaises((ValueError,InterruptedError)):
                self.transfer()
            if failure not in ('finish','check'):
                self.assertNotIn('finish', self.log)
            if failure != 'check':
                self.assertNotIn('check', self.log)
            if 'receiver' in self.log:
                self.assertEqual(self.log[-1], 'close')
            if failure == 'guard':
                self.assertEqual(self.log, [])

    def test_exact_proof_and_immutable_source_required(self):
        proof = self.proof
        for changed in (proof._replace(xid=proof.xid+1), proof._replace(index=bytearray(proof.index)),
                        proof._replace(index_manifest=b''), proof._replace(manifest=b'')):
            self.proof = changed
            with self.assertRaises(ValueError):
                self.transfer()
            self.assertNotIn('receiver', self.log)

    def test_signed_cache_collision(self):
        for at, overlap in ((app.START-app.fs.CHUNK, False), (app.START, True),
                            (app.STOP-app.fs.CHUNK, True), (app.STOP, False)):
            with self.subTest(offset=at):
                self.assertEqual(app.overlap(at, app.fs.CHUNK), overlap)
        for at, size in ((0,0),(-1,4096),(True,4096),(app.fs.END,4096),(app.fs.END-4096,8192)):
            with self.assertRaises(ValueError):
                app.overlap(at,size)
        with tempfile.TemporaryDirectory() as directory:
            key = _TestKey(Path(directory))
            p = self.proof
            def sign(data):
                return key.sign(data,p.scope.generation,p.scope.container)
            import hashlib
            scope = p.scope._replace(anchor_sha256=hashlib.sha256(key.anchor).hexdigest())
            header, row = app.fs.HEADER, app.fs.ENTRY
            entries = list(row.iter_unpack(p.index[header.size:]))
            entries.append((app.START // app.fs.CHUNK,b'b'*48))
            index = header.pack(*header.unpack_from(p.index)[:-1], len(entries)) + b''.join(
                row.pack(*x) for x in sorted(entries))
            self.proof = p._replace(scope=scope, anchor=key.anchor, manifest=sign(self.raw),
                                    index=index, index_manifest=sign(index))
            app.boot.verify(self.raw,self.proof)
            with self.assertRaisesRegex(ValueError, 'cache overlap'):
                self.transfer()
            self.assertNotIn('receiver',self.log)

    def test_unrelated_source_rejected_before_transfer(self):
        original = self.src
        with tempfile.TemporaryDirectory() as directory:
            self.src = Path(directory)/'other'
            with self.src.open('xb') as f:
                f.truncate(app.fs.store.STORE_BYTES)
            with self.assertRaises(ValueError):
                self.transfer()
            self.assertNotIn('receiver', self.log)
        self.src = original

    def test_no_apple_download_or_workspace_without_permission(self):
        for enabled in (False, None, 1):
            with self.assertRaises(ValueError), app.from_apple(self.fail_workspace, None, None, None,
                    allow_network=enabled, scope=None, anchor=None, issue=None, record=None):
                self.fail('entered network job')

    def test_preflight_before_format_and_assembly_binding(self):
        import iceland_volume_cache as cache
        import iceland_account as account
        import os
        account_record = account._record('tester', os.urandom(24).hex())
        params = dict(allow_network=True, scope=self.proof.scope, anchor=self.proof.anchor,
                      issue=lambda *a: None, record=account_record)
        for extra in (dict(issue=None),dict(region='invalid'),dict(record={}),dict(record=None),
                      dict(scope=self.proof.scope._replace(generation=0))):
            with self.assertRaises(ValueError), app.from_apple(self.fail_workspace,None,None,None,**(params|extra)):
                self.fail('accepted incomplete inputs')
        @contextmanager
        def workspace():
            yield self.src.parent
        expected = self.src.parent/'first-install'
        output = dict(checkpoint=self.proof.xid,storage={'disk_identity':'a'*64})
        with patch.object(cache,'prepare_from_apple',return_value=output) as assemble, \
                patch.object(app.volume_binding,'bind',return_value=(self.raw,self.proof)) as bind:
            with app.from_apple(workspace, 'ref','mk','ck', **params) as ready:
                self.assertEqual(ready,(expected/'store',self.raw,self.proof))
            self.assertIs(assemble.call_args.kwargs['record'],account_record)
            self.assertEqual(bind.call_args.args,(expected/'disk',expected/'store','ref'))
            self.assertEqual(bind.call_args.kwargs['disk_identity'],'a'*64)
            output['checkpoint'] += 1
            with self.assertRaises(ValueError), app.from_apple(workspace,'ref','mk','ck',**params):
                self.fail('accepted a different checkpoint')
            bind.assert_called_once()

    def fail_workspace(self):
        self.fail('workspace opened')


if __name__ == '__main__':
    unittest.main()
