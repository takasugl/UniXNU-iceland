# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only FAT checks, ephemeral signed tables and synthetic board files."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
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

    def test_frozen_rejects_volatile_even_under_old_report(self):
        for marker in (b'OPD2513 volatile APFS trial', b'_iceland_trial_ready\0',
                       b'_iceland_trial_transfer\0', b'_iceland_trial_barrier\0'):
            kernel = self.files[esp.KERNEL]+marker
            data = json.loads(self.proof.audit) | {'sha256': esp.digest(kernel), 'fileset_bytes': len(kernel)}
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, 'volatile'):
                esp._audit(data, kernel, self.files[esp.SEED])

    def test_reject_wrong_seed_even_with_matching_report(self):
        seed = self.files[esp.SEED][:-1] + b'\x01'
        audit = json.dumps(json.loads(self.proof.audit) | {'keep_packed_sha256': esp.digest(seed)}).encode()
        pins = self.pins._replace(files=self.pins.files | {esp.SEED: esp.digest(seed)}, audit_sha256=esp.digest(audit))
        with self.assertRaisesRegex(ValueError, 'KeepPacked'):
            esp.assemble(self.files | {esp.SEED: seed}, self.proof._replace(audit=audit), pins)


def collection(native):
    names = ['com.apple.kernel'] + ['example.test.'+str(i) for i in range(78)]
    header = native[:12]
    bodies = [native] + [header+struct.pack('<I16x', 11)]*78
    commands = bytearray()
    offset = 32+64*len(names)
    for name, body in zip(names, bodies, strict=True):
        commands.extend(struct.pack('<IIQQII32s', 0x80000035, 64, 0, offset, 32, 0, name.encode()))
        offset += len(body)
    return header+struct.pack('<III8x', 12, len(names), len(commands))+bytes(commands)+b''.join(bodies)


def volatile_fixture(*, timed=False):
    files, proof, pins = inputs()
    original = files[esp.KERNEL]
    native = original[:12]+struct.pack('<I16x', 2)+original[16:]+b'OPD2513 volatile APFS trial\0'
    for n in (*esp.PROVIDERS, *esp.HARDWARE, *esp.ram.SITES, *esp.ram.DENIED):
        native += b'_'+n.encode()+b'\0'
    if timed:
        native += (b'_iceland_trial_mount_begin\0_iceland_trial_mount_done\0iceland-mount-timeout\0'
                   b'[Iceland] Owner mounts complete, deadline cancelled\0[Iceland] Still waiting for root media\0')
    files[esp.KERNEL] = collection(native)
    common = dict(boot_authorized=False, device_tested=False, device_install_allowed=False,
                  runtime_qualified=False, entire_image_read_only_verified=False)
    data = dict(**common, rc16_native_reproduced=True, rc16_fileset_reproduced=True)
    for mode in ('control', 'trial'):
        check = dict(ram_routes_checked=8, denials_checked=4, frozen_measurements_checked=2,
                     entire_image_read_only_verified=False, rawdump_writer_present=False,
                     storage_archive_hardware=list(esp.HARDWARE), scsi_gate_sha256='a'*64,
                     volatile_providers=[])
        if mode == 'trial':
            check.update(volatile_providers=list(esp.PROVIDERS), volatile_callers=esp.CALLERS)
        common_mode = dict(**common, mode=mode, unresolved=0, storage_audit=check)
        unit = native if mode == 'trial' else original
        kc = files[esp.KERNEL] if mode == 'trial' else original+b'control'
        objects = {n: esp.digest((mode+n).encode()) for n in esp.OBJECTS}
        source = dict(entry='com.apple.kernel', native_sha256=esp.digest(unit), kernelcache_sha256='c'*64)
        data[mode] = dict(
            native=dict(**common_mode, bytes=len(unit), sha256=esp.digest(unit), kext_prelinked=False,
                        full_kernel_linked=True, link_warnings=24, warning_sha256='e'*64, input_sha256=objects,
                        diagnostic_sha256='f'*64, keep_packed_sha256=esp.digest(files[esp.SEED])),
            prelink=dict(**common_mode, fileset_bytes=len(kc), sha256=esp.digest(kc), kext_prelinked=True,
                         members=79, closure=86, stubbed=0, input=source))
    audit = json.dumps(data).encode()
    return (files, proof._replace(audit=audit),
            pins._replace(files={n: esp.digest(b) for n, b in files.items()}, audit_sha256=esp.digest(audit)),
            native)


class VolatileEsp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files, cls.proof, cls.pins, cls.native = volatile_fixture()

    def pack(self, audit=None, native=None, pin=None, files=None):
        native = self.native if native is None else native
        files = self.files if files is None else files
        proof = self.proof if audit is None else self.proof._replace(audit=audit)
        pins = self.pins._replace(files={n: esp.digest(b) for n, b in files.items()},
                                  audit_sha256=esp.digest(proof.audit))
        return esp.assemble_volatile(files, proof, pins, native=native, native_sha256=pin or esp.digest(native))

    def test_ram_profile_rejects_diagnostic_writer(self):
        for marker in (b'_ice_log_command\0', b'_ice_log_save_locked\0', b'_ice_log_event\0'):
            for target in ('native', 'prelink'):
                data = json.loads(self.proof.audit)
                native = self.native + (marker if target == 'native' else b'')
                kernel = self.files[esp.KERNEL] + (marker if target == 'prelink' else b'')
                pair = data['trial']
                pair['native'].update(sha256=esp.digest(native), bytes=len(native))
                pair['prelink']['input']['native_sha256'] = esp.digest(native)
                pair['prelink'].update(sha256=esp.digest(kernel), fileset_bytes=len(kernel))
                with self.subTest(target=target, marker=marker), self.assertRaisesRegex(ValueError, 'diagnostic writer'):
                    self.pack(json.dumps(data).encode(), native=native, files=self.files | {esp.KERNEL: kernel})

    def test_timer_requires_separate_diagnostic_profile(self):
        files, proof, pins, native = volatile_fixture(timed=True)
        def pack(**kw):
            return esp.assemble_volatile(files, proof, pins, native=native,
                                         native_sha256=esp.digest(native), **kw)
        for flags in ({}, {'screen_log': True}, {'mount_timeout': True},
                      {'screen_log': True, 'mount_timeout': 1}):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                pack(**flags)
        # The fixture has timer names and messages but no live call sites.
        with self.assertRaises(ValueError):
            pack(screen_log=True, mount_timeout=True)
        with patch.object(esp.timer_audit, 'verify', return_value={
                'mount_timeout_seconds': 900, 'executables_checked': 2}) as check:
            disk, _, report = pack(screen_log=True, mount_timeout=True)
        check.assert_called_once_with(native, files[esp.KERNEL])
        for result in ({'mount_timeout_seconds': 900, 'executables_checked': 1},
                       {'mount_timeout_seconds': 90, 'executables_checked': 2}):
            with patch.object(esp.timer_audit, 'verify', return_value=result), self.assertRaises(ValueError):
                pack(screen_log=True, mount_timeout=True)
        self.assertIn(b'vc-text=1', esp.first._payload_files(memoryview(disk), first=True)[0])
        self.assertEqual(report['mount_timeout_seconds'], 900)
        self.assertFalse(report['persistent_writes'])
        self.assertFalse(report['device_install_allowed'])
        with self.assertRaises(ValueError):
            esp.assemble_volatile(self.files, self.proof, self.pins, native=self.native,
                                  native_sha256=esp.digest(self.native), screen_log=True, mount_timeout=True)

    def test_owner_mount_arguments(self):
        src = self.files[esp.CONFIG]
        legacy = b'apfs-boot-shim=1'
        wanted = b'apfs-boot-shim=0'
        result = esp._volatile_config(src)
        self.assertEqual(result, src.replace(esp.OLD_TITLE, esp.VOLATILE_TITLE).replace(legacy, wanted))
        self.assertIn(legacy, esp._config(src))
        for arg in (b'', wanted, legacy+b' '+legacy, legacy+b' '+wanted, legacy+b' dyld_flags=8',
                    legacy+b' dyld_flags=0x8', b'foo-'+legacy, legacy+b' '+b'x'*1024):
            with self.subTest(arg=arg[:40]), self.assertRaises(ValueError):
                esp._volatile_config(src.replace(legacy, arg))
        with self.assertRaises(ValueError):
            esp._volatile_config(src+b'\n# '+legacy+b'\n')

    def test_offline_fat_without_frozen_pairing(self):
        disk, archive, report = self.pack()
        self.assertEqual(report['layout'], 'iceland-volatile-v1')
        self.assertIn(esp.VOLATILE_TITLE, disk)
        config = esp.first._payload_files(memoryview(disk), first=True)[0]
        self.assertEqual(config, esp._volatile_config(self.files[esp.CONFIG]))
        self.assertIn(b'apfs-boot-shim=0', config)
        self.assertNotIn(b'apfs-boot-shim=1', config)
        self.assertNotIn(esp.TITLE, disk)
        self.assertEqual(esp.digest(archive), report['gzip_sha256'])
        self.assertTrue(report['volatile_overlay'])
        self.assertEqual(report['native_sha256'], esp.digest(self.native))
        for key in ('boot_authorized', 'device_tested', 'device_install_allowed', 'runtime_qualified',
                    'frozen_read_only', 'firmware_paired', 'persistent_writes'):
            self.assertIs(report[key], False)
        with self.assertRaises(ValueError):
            esp.assemble(self.files, self.proof, self.pins)

    def test_complete_report_and_binding(self):
        for path, bad in (('trial.native.bytes', 0), ('trial.native.sha256', 'c'*64),
                          ('trial.prelink.input.native_sha256', 'e'*64),
                          ('trial.prelink.input.kernelcache_sha256', 'd'*64),
                          ('trial.prelink.fileset_bytes', 1), ('trial.prelink.sha256', 'd'*64),
                          ('trial.prelink.members', 78), ('trial.prelink.closure', 85),
                          ('trial.prelink.stubbed', False), ('trial.native.unresolved', False),
                          ('trial.native.keep_packed_sha256', 'd'*64),
                          ('trial.native.storage_audit.ram_routes_checked', 7),
                          ('trial.prelink.storage_audit.denials_checked', 3),
                          ('trial.native.storage_audit.rawdump_writer_present', True),
                          ('trial.prelink.storage_audit.volatile_callers', {}),
                          ('trial.native.storage_audit.storage_archive_hardware', ['opd_ufs_unixnu_write']),
                          ('trial.prelink.boot_authorized', True), ('control.native.diagnostic_sha256', 'a'*64),
                          ('rc16_fileset_reproduced', 1), ('control', None), ('device_install_allowed', True)):
            data = json.loads(self.proof.audit)
            node = data
            fields = path.split('.')
            for field in fields[:-1]:
                node = node[field]
            node[fields[-1]] = bad
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.pack(json.dumps(data).encode())
        for bad in (json.dumps(json.loads(self.proof.audit)['trial']).encode(),
                    b'{"boot_authorized":true,'+self.proof.audit[1:]):
            with self.assertRaises(ValueError):
                self.pack(bad)
        with self.assertRaises(ValueError):
            self.pack(native=self.native+b'x')
        with self.assertRaises(ValueError):
            self.pack(pin='d'*64)

    def test_changed_fileset_even_when_repinned(self):
        kernel = self.files[esp.KERNEL]
        for pattern in (b'com.apple.kernel', b'OPD2513 volatile APFS trial', b'_iceland_trial_transfer',
                        b'_opd_ufs_bootb_sync', b'_opd2513_ufs_flush_panic', b'_ice_diag_ram'):
            bad = kernel.replace(pattern, b'x'*len(pattern))
            data = json.loads(self.proof.audit)
            data['trial']['prelink']['sha256'] = esp.digest(bad)
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                self.pack(json.dumps(data).encode(), files=self.files | {esp.KERNEL: bad})


if __name__ == '__main__':
    unittest.main()
