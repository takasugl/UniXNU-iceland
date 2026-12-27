# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only FAT checks, ephemeral signed tables and synthetic board files."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zlib

import iceland_volume_esp as esp
import test_iceland_adt as trees

sys.path.insert(0, esp._UBOOT)
try:
    import test_frozen_store as fixtures
finally:
    sys.path.remove(esp._UBOOT)


def inputs():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixtures.synthetic(root/'test')
        key = fixtures._TestKey(root)
        raw, index = fixtures.cp.mapping(), fixtures.build(root/'test')
        generation, identity, xid = fixtures.GENERATION, fixtures.IDENTITY, fixtures.cp.XID
        scope = esp.frozen.signed.Scope(esp.digest(key.anchor), generation, identity, xid)
        signed = esp.frozen.Proof(scope, key.anchor, key.sign(raw, generation, identity),
                                  index, key.sign(index, generation, identity), xid)
    seed = esp.frozen.packed(raw, signed)
    kernel = (bytes.fromhex('cffaedfe0c000001020000c00c000000') +
              b'_ice_diag_ram\0_iceland_import_frozen_seed\0_iceland_reject_frozen_write\0' +
              b'_iceland_verified_apfs_role\0' +
              hashlib.sha384(raw).digest() + hashlib.sha384(index).digest())
    tree = trees._root(trees._node(b'chosen', trees.TARGETS, [
        trees._node(b'memory-map', [(b'PackedRAMDisk', bytes(16))])]))
    cfg = '''version = 1
[boot]
default = "xnu"
timeout = 0
[kits]
autoload = false
[[entry]]
id = "xnu"
title = "UniXNU macOS (OPD2513)"
type = "xnu"
path = "Payloads/kernel.macho"
initrd = "Payloads/scratch-data.img"
args = "apfs-boot-shim=1 data-persist=2 boot-payload-release=1"
'''
    for action in ('reset', 'shutdown', 'tools'):
        cfg += f'[[entry]]\nid = "{action}"\ntype = "action"\naction = "{action}"\n'
    files = {esp.CONFIG: cfg.encode(), esp.KERNEL: kernel, esp.SEED: seed, 'kernel.macho.adt': tree,
             'kernel.macho.trustcache': b'trust cache', 'kernel.macho.gpuaddon': b'GPU' * 820}
    report = dict(mode='trial', sha256=esp.digest(kernel), fileset_bytes=len(kernel), keep_packed_sha256=esp.digest(seed),
                  kext_prelinked=True, controls_reproduced=True, unresolved=0, stubbed=0, members=79, closure=86,
                  ram_routes_checked=8, denials_checked=4, frozen_measurements_checked=2, device_tested=False,
                  entire_image_read_only_verified=False, runtime_qualified=False, rawdump_writer_present=False,
                  device_install_allowed=False, boot_authorized=False)
    audit = json.dumps(report).encode()
    return (files, esp.Proof(raw, signed, audit),
            esp.Pins({n: esp.digest(b) for n, b in files.items()}, esp.digest(audit), scope))


class FrozenEsp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files, cls.proof, cls.pins = inputs()

    def test_fat_and_host_archive(self):
        disk, packed, report = esp.assemble(self.files, self.proof, self.pins)
        self.assertEqual(len(disk), 200 << 20)
        self.assertEqual(report['esp_crc32'], zlib.crc32(disk))
        self.assertEqual(report['esp_sha256'], esp.digest(disk))
        self.assertEqual(report['gzip_content'], 'fat-only')
        self.assertEqual(report['logical_bytes'], 299 << 30)
        for key in ('firmware_paired', 'boot_authorized', 'device_install_allowed', 'device_tested'):
            self.assertIs(report[key], False)
        self.assertIn(esp.TITLE, disk)
        self.assertIn(esp.OLD_TITLE, self.files[esp.CONFIG])
        for bad in (packed[:-1], packed+b'\0', packed*2, packed[::-1]):
            with self.assertRaises((ValueError, zlib.error)):
                esp._unpack(bad, disk)
        modified = bytearray(disk)
        modified[disk.index(b'trust cache')] ^= 1
        with self.assertRaisesRegex(ValueError, 'FAT file'):
            esp._readback(modified, self.files | {esp.CONFIG: esp._config(self.files[esp.CONFIG])})

    def test_mutated_components_and_legacy_paths(self):
        for name in self.files:
            altered = self.files | {name: self.files[name]+b'x'}
            with self.assertRaisesRegex(ValueError, 'digest'):
                esp.assemble(altered, self.proof, self.pins)
        for first in (False, True):
            with self.assertRaises(ValueError):
                esp.fat.build_esp(self.files, first=first)
        with self.assertRaises(ValueError):
            esp._config(self.files[esp.CONFIG].replace(b'data-persist=2', b'data-persist=2 rd=uuid'))

    def test_reject_signed_table_or_scope_changes(self):
        f = self.proof.signed
        for sig in (f._replace(xid=f.xid+1), f._replace(manifest=f.index_manifest),
                    f._replace(index_manifest=f.manifest), f._replace(index=f.index[:-1]),
                    f._replace(scope=f.scope._replace(anchor_sha256='0'*64))):
            with self.assertRaises(ValueError):
                esp.assemble(self.files, self.proof._replace(signed=sig), self.pins)
        with self.assertRaises(ValueError):
            esp.assemble(self.files, self.proof._replace(mapping=self.proof.mapping[:-1]), self.pins)

    def test_bad_report_even_with_matching_digest(self):
        for key, val in (('stubbed',1), ('unresolved',1), ('rawdump_writer_present',True),
                         ('device_tested', True), ('sha256','0'*64), ('keep_packed_sha256','0'*64)):
            audit = json.dumps(json.loads(self.proof.audit) | {key: val}).encode()
            with self.assertRaisesRegex(ValueError, 'audited'):
                esp.assemble(self.files, self.proof._replace(audit=audit),
                             self.pins._replace(audit_sha256=esp.digest(audit)))

    def test_reject_wrong_seed_even_with_matching_report(self):
        seed = self.files[esp.SEED][:-1] + b'\x01'
        audit = json.dumps(json.loads(self.proof.audit) | {'keep_packed_sha256': esp.digest(seed)}).encode()
        pins = self.pins._replace(files=self.pins.files | {esp.SEED: esp.digest(seed)}, audit_sha256=esp.digest(audit))
        with self.assertRaisesRegex(ValueError, 'KeepPacked'):
            esp.assemble(self.files | {esp.SEED: seed}, self.proof._replace(audit=audit), pins)


if __name__ == '__main__':
    unittest.main()
