# SPDX-License-Identifier: BSD-2-Clause-Patent
"""New assembly, independent issuer. Only the APFS extent walker uses a fixture."""
import hashlib
import unittest
from unittest.mock import Mock, patch
import uuid

import test_frozen_audit as audit
from test_signed_map import _TestKey
import volume_binding as binding

boot = binding.boot
store = binding.store


class Enroll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        audit.FrozenAudit.setUpClass()
        cls.addClassCleanup(audit.FrozenAudit.doClassCleanups)
        a = audit.FrozenAudit
        cls.path, cls.raw = a.installed, a.raw
        cls.disk = cls.path.parent / 'synthetic.logical'
        cls.key = _TestKey(cls.path.parent)
        cls.identity = store.verify(cls.disk, cls.path)['disk_identity']
        cls.scope = boot.signed.Scope(hashlib.sha256(cls.key.anchor).hexdigest(), 16, a.identity, audit.cp.XID)
        cls.pin = hashlib.sha384(a.raw).hexdigest()

    def setUp(self):
        self.sign = Mock(side_effect=self.key.sign)
        self.head = self.enterContext(patch.object(binding.maps, 'inventory', return_value=(
            self.raw, dict(format='ICEMAP01', boot_authorized=False, map_sha384=self.pin))))
        self.walk = self.enterContext(patch.object(binding.maps, 'verify_store', return_value=dict(
            matched=True, boot_authorized=False, map_sha384=self.pin)))

    def enroll(self, **changes):
        kwargs = dict(scope=self.scope, disk_identity=self.identity, anchor=self.key.anchor, issue=self.sign)
        return binding.bind(self.disk, self.path, self.path.parent, **(kwargs | changes))

    def test_pair_is_accepted_by_strict_transport(self):
        raw, proof = self.enroll()
        self.assertEqual(raw, self.raw)
        self.assertEqual(proof.scope, self.scope)
        self.assertEqual([c.args[0][:8] for c in self.sign.call_args_list], [b'ICEMAP01', b'ICESTR01'])
        self.assertIn(proof.index, boot.packed(raw, proof))
        self.assertEqual(proof.xid, audit.cp.XID)
        self.assertEqual(self.identity, store.verify(self.disk, self.path)['disk_identity'])

    def test_wrong_input_never_reaches_issuer(self):
        for changes in (dict(disk_identity='0'*64), dict(scope=self.scope._replace(generation=True)),
                        dict(anchor=bytes(395)), dict(scope=self.scope._replace(container=uuid.uuid4())),
                        dict(scope=self.scope._replace(minimum_xid=audit.cp.XID - 1)),
                        dict(scope=self.scope._replace(minimum_xid=audit.cp.XID + 1))):
            with self.subTest(list(changes)), self.assertRaises(ValueError):
                self.enroll(**changes)
        self.sign.assert_not_called()

    def test_mapping_must_match_both_files(self):
        self.walk.return_value['matched'] = False
        with self.assertRaises(ValueError):
            self.enroll()
        self.sign.assert_not_called()
        self.walk.return_value['matched'] = True
        self.head.return_value[1]['boot_authorized'] = True
        with self.assertRaises(ValueError):
            self.enroll()
        self.sign.assert_not_called()

    def test_rejects_a_signature_from_another_generation(self):
        for prefix in (b'ICEMAP01', b'ICESTR01'):
            def stale(data, generation, container):
                return self.key.sign(data, generation - int(data.startswith(prefix)), container)
            with self.subTest(prefix), self.assertRaises(ValueError):
                self.enroll(issue=stale)

    def test_modification_during_issuance_never_returns_a_pair(self):
        def change(data, generation, container):
            self.disk.touch()
            return self.key.sign(data, generation, container)
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.enroll(issue=change)


if __name__ == '__main__':
    unittest.main()
