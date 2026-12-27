# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the native journal verifier over an isolated sparse APFS fixture."""
import hashlib
import struct
import unittest
from unittest.mock import patch
from test_signed_map import _TestKey

import live_journal as journal
import live_native as native
import test_frozen_audit as base


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = base.FrozenAudit
        cls.addClassCleanup(cls.fixture.doClassCleanups)
        cls.fixture.setUpClass()
        f = cls.fixture
        cls.exe = native._binary(f.installed.parent)
        cls.source = journal.Source('b'*64, hashlib.sha384(f.raw).hexdigest(),
                                    hashlib.sha384(f.index).hexdigest(), f.generation,
                                    f.identity, base.cp.XID)

    def replay(self, *batches):
        f = self.fixture
        return native._run(self.exe, f.installed, f.raw, f.index, self.source, batches)

    def test_matching_clones_still_require_original_signed_inventory(self):
        f = self.fixture
        boot, store = native.boot, native.store
        root = f.installed.parent
        key = _TestKey(root)
        disk, image = root/'extra.logical', root/'extra.store'
        off = (journal.FIRST+4096)*4096
        with disk.open('xb') as out:
            out.truncate(store.DISK_BYTES)
            out.seek(journal.FIRST*4096)
            out.write(base.cp.fixture()[0])
            out.seek(off)
            out.write(b'a'*4096)
        store.build(disk,image)
        scope = boot.signed.Scope(hashlib.sha256(key.anchor).hexdigest(), f.generation, f.identity, base.cp.XID)
        index = boot.fs.build(image,hashlib.sha384(f.raw).digest(),f.generation,f.identity,base.cp.XID)
        proof = boot.Proof(scope,key.anchor,key.sign(f.raw,f.generation,f.identity),index,
                           key.sign(index,f.generation,f.identity),base.cp.XID)
        for path, pos in ((disk,off),(image,off+store.PAYLOAD_OFFSET)):
            with path.open('r+b') as out:
                out.seek(pos)
                out.write(b'b'*4096)
        store.verify(disk,image)
        with patch.object(native,'_binary') as compile_worker:
            with self.assertRaisesRegex(ValueError,'signed physical inventory'):
                with native.checked(image,disk,f.raw,proof):
                    self.fail('accepted matching clones with unverified payload')
            compile_worker.assert_not_called()

    def test_base_only_and_invalid_input(self):
        self.assertEqual(self.replay(), base.cp.XID)
        for role, payload in [('System', bytes(4104)), ('Data', bytes(4103)), ('VM', b'')]:
            with self.assertRaises(ValueError):
                self.replay((role, payload))

    def test_well_framed_but_incomplete_checkpoint(self):
        nx = base.cp.fixture(base.cp.XID+1, 2)[0]
        batch = struct.pack('<Q', journal.FIRST) + nx
        self.assertEqual(journal._checkpoint(self.source, base.cp.XID, batch), base.cp.XID+1)
        for role in ('Data', 'VM'):
            with self.assertRaisesRegex(ValueError, 'native rejection'):
                self.replay((role, batch))


if __name__ == '__main__':
    unittest.main()
