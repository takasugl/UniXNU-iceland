# SPDX-License-Identifier: BSD-2-Clause-Patent
"""End-to-end synthetic signed map tests. No mount, kernel or device."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

import rehearse_signed_boot as signed
import test_boot_audit as audit
import test_signed_map as signer

cp, store = audit.cp, audit.store


class SignedTrial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.raw = cp.mapping()
        cls.container = uuid.UUID(int=1)
        cls.manifest, cls.anchor = signer.sign_for_test(cls.raw, 7, cls.container)
        cls.scope = signed.Scope(hashlib.sha256(cls.anchor).hexdigest(), 7, cls.container, cp.XID)
        cls.host = audit.binary(cls.work)

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.work)))
        self.image = self.tmp / 'store'
        self.mock = self.enterContext(patch.object(signed.mounts, 'rehearse', return_value=dict(
            xnu_partial_linked=True, storage_pair_linked=True, linked=False, boot_authorized=False,
            device_tested=False, required_provider='iceland_verified_apfs_role')))
        self.inventory = self.enterContext(patch.object(audit.maps, 'verify_store', return_value=dict(
            matched=True, boot_authorized=False, map_sha384=hashlib.sha384(self.raw).hexdigest())))
        self.compile = self.enterContext(patch.object(audit, 'binary', return_value=self.host))

    def disk(self, corrupt=False):
        logical = self.tmp / 'logical'
        fixture = audit.disk.fixture()[32+4096:]
        with logical.open('xb') as f:
            f.truncate(store.DISK_BYTES)
            for i, block in enumerate((0, store.PAGES-5, store.PAGES-1, 256)):
                f.seek(block * 4096)
                f.write(fixture[4096*i:4096*(i+1)])
            pages = cp.fixture()
            if corrupt:
                pages[cp.VOLUMES[2]][320] ^= 1
                cp.seal(pages[cp.VOLUMES[2]])
            for i, page in pages.items():
                f.seek((cp.update.FIRST+i)*4096)
                f.write(page)
        store.build(logical, self.image)

    def attempt(self, scope=None, manifest=None):
        return signed.rehearse(self.tmp, self.tmp, self.image, self.raw,
                               self.manifest if manifest is None else manifest, self.anchor,
                               self.scope if scope is None else scope)

    def test_signed_precedes_disk_access(self):
        with self.assertRaisesRegex(ValueError, 'anchor'):
            self.attempt(self.scope._replace(anchor_sha256='0'*64))
        with self.assertRaisesRegex(ValueError, 'VerifiedRoot'):
            self.attempt(manifest=signer.changed(self.manifest, 160))
        with self.assertRaises(ValueError):
            self.attempt(self.scope._replace(generation=8))
        self.inventory.assert_not_called()
        self.compile.assert_not_called()
        self.mock.assert_not_called()

    def test_different_live_container(self):
        self.disk()
        other = uuid.uuid4()
        envelope, anchor = signer.sign_for_test(self.raw, 7, other)
        scope = self.scope._replace(container=other, anchor_sha256=hashlib.sha256(anchor).hexdigest())
        with self.assertRaisesRegex(ValueError, 'container'):
            signed.rehearse(self.tmp, self.tmp, self.image, self.raw, envelope, anchor, scope)
        self.inventory.assert_not_called()
        self.mock.assert_not_called()

    def test_minimum_live_xid(self):
        self.disk()
        for minimum in [True, 0, -1, cp.XID+1, 1 << 64]:
            with self.subTest(minimum=minimum), self.assertRaisesRegex(ValueError, 'checkpoint'):
                self.attempt(self.scope._replace(minimum_xid=minimum))
        self.mock.assert_not_called()

    def test_bad_live_preboot(self):
        self.disk(corrupt=True)
        with self.assertRaisesRegex(ValueError, 'contents'):
            self.attempt()
        self.compile.assert_called_once()
        self.mock.assert_not_called()

    def test_replaced_store_during_inventory(self):
        self.disk()
        def changed(*args):
            self.image.rename(self.tmp / 'former')
            self.image.touch()
            return self.inventory.return_value
        self.inventory.side_effect = changed
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.attempt()
        self.compile.assert_not_called()
        self.mock.assert_not_called()

    def test_bad_inventory(self):
        self.disk()
        self.inventory.return_value['matched'] = False
        with self.assertRaisesRegex(ValueError, 'inventory'):
            self.attempt()
        self.compile.assert_not_called()
        self.mock.assert_not_called()

    def test_preflight_no_grant(self):
        self.disk()
        result = self.attempt()
        self.assertTrue(result['signed_map_checked'])
        self.assertFalse(result['boot_authorized'])
        self.assertFalse(result['device_tested'])
        self.assertEqual(result['required_provider'], 'iceland_verified_apfs_role')
        self.assertEqual(self.mock.call_args.kwargs['pin'], hashlib.sha384(self.raw).hexdigest())
        self.assertFalse(self.mock.call_args.kwargs['mapping'].exists())
        self.mock.return_value['boot_authorized'] = True
        with self.assertRaisesRegex(ValueError, 'trial'):
            self.attempt()

    def test_reject_alias_and_unbounded(self):
        p = self.tmp / 'example'
        p.write_bytes(b'short')
        self.assertEqual(signed.bounded(p, 5, 5), b'short')
        q = self.tmp / 'alias'
        q.symlink_to(p)
        with self.assertRaises(ValueError):
            signed.bounded(q, 1, 100)
        with self.assertRaises(ValueError):
            signed.bounded(p, 1, 4)


if __name__ == '__main__':
    unittest.main()
