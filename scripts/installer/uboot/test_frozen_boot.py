# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline checks for the read-only trial and the original loader's transport."""
import hashlib
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

import rehearse_frozen_boot as boot
import test_frozen_store as fixture
import test_system_disk as disk


def transport(raw, index, packed):
    with tempfile.TemporaryDirectory() as root:
        work = Path(root)
        flags = ['-O2', '-Wall', '-Wextra', '-Werror']
        vs = disk.CORE / 'drivers/DarwinBoot/DarwinBootPkg/Driver'
        subprocess.run([os.environ.get('CC','cc'), '-std=c11', *flags, '-I',vs,
                        '-c', boot.HERE/'test_frozen_transport.c', '-o', 'loader.o'],
                       cwd=root, timeout=60, check=True)
        libs = [] if sys.platform=='darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX','c++'), '-std=c++20', *flags, '-I',disk.CORE/'drivers/RamBlock',
                        boot.HERE/'test_frozen_payload.cpp', 'loader.o', *libs, '-o', 'transport'],
                       cwd=root, timeout=60, check=True)
        header = struct.pack('<QQ48s48s', len(raw), len(index),
                             hashlib.sha384(raw).digest(), hashlib.sha384(index).digest())
        subprocess.run([work/'transport'], cwd=root, timeout=60, check=True, input=header+packed)


class FrozenBoot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        work = Path(tmp.name)
        fixture.synthetic(work/'sample')
        key = fixture._TestKey(work)
        cls.raw, index = fixture.cp.mapping(), fixture.build(work/'sample')
        g, uid, xid = fixture.GENERATION, fixture.IDENTITY, fixture.cp.XID
        scope = boot.signed.Scope(hashlib.sha256(key.anchor).hexdigest(), g, uid, xid)
        cls.proof = boot.Proof(scope, key.anchor, key.sign(cls.raw,g,uid), index, key.sign(index,g,uid), xid)
        cls.future = key.sign(index,g+1,uid)

    def test_early_owner_manifest(self):
        from unittest.mock import patch
        with patch.object(sys, 'path', [str(boot.HERE.parent), *sys.path]):
            import iceland_volume_adt as adt
            import test_iceland_volume_adt as fixture
            import trial_manifest as early
            source = fixture.make()
            out = early.prepare(source, self.raw, self.proof)
            props = {}
            self.assertEqual(adt.adt._offsets(out, chosen=props), adt.adt._offsets(source))
            start, end = props[b'boot-manifest-hash']
            self.assertEqual(end - start, 48)
            self.assertNotEqual(out[start:end], bytes(48))
            domain, stop = props[b'owner-boot-manifest-domain']
            self.assertEqual(out[domain:stop], b'VerifiedRoot.OwnerBootSet.v1\0')
            for key in (b'boot-manifest-hash', b'owner-boot-manifest-domain'):
                other = source.replace(b'boot-uuid'.ljust(32, b'\0'), key.ljust(32, b'\0'))
                with self.assertRaises(ValueError):
                    early.prepare(other, self.raw, self.proof)
            with self.assertRaises(ValueError):
                early.prepare(source, self.raw, self.proof._replace(index_manifest=self.future))
            with self.assertRaises(ValueError):
                early.prepare(source, self.raw[:-1], self.proof)
            with self.assertRaises(ValueError):
                early.transform(b'unknown')
            with self.assertRaisesRegex(ValueError, 'manifest'):
                boot.mounts.compile_chain(None, None, early_manifest=True)

    def test_transport(self):
        packed = boot.packed(self.raw, self.proof)
        length = len(packed)-48
        self.assertEqual(length%4096, 0)
        self.assertEqual(struct.unpack_from('<8sIIQQQQ',packed),
                         (b'DBRDISK1',1,4096,disk.PAGES*4096,1,0,length))
        self.assertEqual(packed[48:80],disk.fixture()[:32])
        transport(self.raw,self.proof.index,packed)

    def test_script_and_builder_share_strict_proof_type(self):
        script = runpy.run_path(str(boot.HERE/'rehearse_frozen_boot.py'))
        proof = script['Proof'](*self.proof)
        self.assertIs(type(proof), boot.Proof)
        self.assertEqual(boot.verify(self.raw,proof),script['verify'](self.raw,self.proof))
        with self.assertRaises(ValueError):
            boot.verify(self.raw,tuple(proof))

    def test_reject_mixed_proofs(self):
        p = self.proof
        s = p.scope
        for case in (None, tuple(p), p._replace(scope=None), p._replace(anchor=b''),
                     p._replace(scope=s._replace(anchor_sha256='0'*64)), p._replace(xid=True),
                     p._replace(xid=p.xid+1), p._replace(scope=s._replace(minimum_xid=p.xid+1)),
                     p._replace(scope=s._replace(container=uuid.UUID(int=2))),
                     p._replace(scope=s._replace(generation=s.generation+1)),
                     p._replace(manifest=p.index_manifest), p._replace(index_manifest=p.manifest),
                     p._replace(index_manifest=self.future), p._replace(index=p.index[:-1])):
            with self.assertRaises(ValueError):
                boot.packed(self.raw,case)
        with self.assertRaises(ValueError):
            boot.packed(self.raw[:-1],p)

    def test_compact(self):
        first,second = boot.verify(self.raw,self.proof)
        boot.check_pins(first+second,self.raw,self.proof)
        for data in (first,second,first+second+self.raw,first+second+self.proof.index):
            with self.assertRaises(ValueError):
                boot.check_pins(data,self.raw,self.proof)


if __name__ == '__main__':
    unittest.main()
