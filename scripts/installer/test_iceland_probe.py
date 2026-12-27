# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline probe and backup tests. No block devices, mounting or flashing."""
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import uuid
import zlib

import iceland_backup as backup
import iceland_fresh as fresh
import iceland_layout as layout
import iceland_probe as ip
import iceland_store as store
from test_iceland_layout import fixture, manifest, metadata, seed


def profile(folder, **changes):
    fields = dict(model='OPD2513', disk_bytes=ip.DISK_BYTES, slot='b', boot_environment='uboot-ram')
    fields.update(changes)
    (folder / 'device.json').write_text(json.dumps(fields))


def unified_headers():
    """Header only. Do not build a disk, touch a device or consume private fixtures."""
    good = store.store_header(store.PAGES, 11)
    yield good
    for damaged in ((0,), (60,), (64,), (72,), (124,), (0, 64)):
        page = bytearray(good)
        for offset in damaged:
            page[offset] ^= 1
        yield bytes(page)


def history_fixture(dst, workspace):
    """Opt-in local exercise with historical artifacts. Never a current backup."""
    folder, base = Path(dst), Path(workspace)
    inputs={name:base/name for name in [*ip.SNAPSHOT, 'boot_a.img']}
    folder.mkdir(mode=0o700)
    for name, path in inputs.items():
        with (folder / name).open('xb') as out:
            out.write(ip.regular(path, ip.SNAPSHOT.get(name, ip.BOOT_BYTES)))
    profile(folder)
    return folder


def gpt_pair():
    """Populate a synthetic LUN0, with no personal GPT IDs in this test."""
    disk = fixture(layout.BLOCK, 32, total=layout.DISK_BLOCKS, user_start=layout.USER_FIRST)
    p, b = bytearray(disk.primary), bytearray(disk.backup)
    table = bytearray(layout.BLOCK)
    for n, name in enumerate(ip.LUN0_NAMES):
        start, end = 6 + n, 6 + n
        if name == 'userdata':
            start, end = layout.USER_FIRST, layout.MACOS_FIRST - 1
        elif name == 'unixnu':
            start, end = layout.MACOS_FIRST, layout.MACOS_LAST
        flags = (1 << 50) if name.endswith('_b') else 0
        struct.pack_into('<16s16sQQQ72s', table, n * 128, layout.LINUX_DATA, uuid.uuid4().bytes_le,
                         start, end, flags, name.encode('utf-16-le'))
    p[8192:12288] = b[:4096] = table
    for buf, pos in ((p, 4096), (b, len(b) - 4096)):
        struct.pack_into('<I', buf, pos + 88, zlib.crc32(table))
        struct.pack_into('<I', buf, pos + 16, 0)
        struct.pack_into('<I', buf, pos + 16, zlib.crc32(buf[pos:pos + 92]))
    return p, b


class ProbeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / 'fixture'
        self.dest = Path(tmp.name) / 'backup'
        self.source.mkdir()
        profile(self.source)
        p, b = gpt_pair()
        root, disk = manifest(), seed()
        for name, data in [('boot_a.img', b'android'), ('boot_b.img', b'boot-v1'),
                           ('gpt-primary.img', p), ('gpt-backup.img', b), ('root-header.bin', root),
                           ('metadata.bin', metadata(disk))]:
            (self.source / name).write_bytes(data)

        def inspect(blob):
            ip.require(blob in (b'boot-v1', b'boot-v2'), 'unrecognized boot_b')
            return blob.decode(), disk

        for target in (patch.multiple(layout, ROOT_DIGEST=root[-32:].hex(),
                                      SEED_ID=layout.packed.seed_identity(*layout.packed.regions(disk))),
                       patch.multiple(ip, BOOT_BYTES=7, ANDROID_SHA256=ip.digest(b'android'),
                                      inspect_boot=inspect),
                       patch.object(backup, 'ANDROID_SHA256', ip.digest(b'android')),
                       patch.dict(ip.SNAPSHOT, {'boot_b.img': 7}),
                       patch.object(ip, '_live', side_effect=AssertionError('hardware access'))):
            target.start()
            self.addCleanup(target.stop)

    def save(self):
        result = backup.create_backup(self.dest, self.source)
        self.assertFalse(result['current_backup'])
        self.assertFalse(result['data_backed_up'])
        return result['manifest_sha256']

    def test_slot_sources(self):
        self.assertEqual(ip._slot('ice.abl_slot=b', 'androidboot.slot_suffix = "_b"'), 'b')
        self.assertEqual(ip._slot('androidboot.slot=a'), 'a')
        self.assertIsNone(ip._slot('iceland.slot=A androidboot.mode=normal'))
        self.assertIsNone(ip._slot('ice.abl_slot=unknown'))
        for text in ('ice.abl_slot=b androidboot.slot=a', 'ice.abl_slot=',
                     'ice.abl_slot=unknown androidboot.slot=b',
                     'androidboot.slot_suffix=other', 'ice.abl_slot=bjunk'):
            with self.assertRaises(ValueError):
                ip._slot(text)

    def test_no_fallback_model_capacity_slot_and_regular_files(self):
        report = ip.probe(self.source)
        self.assertEqual(report['mode'], 'simulation')
        self.assertTrue(report['tail_reserved'])
        self.assertFalse(report['writes_enabled'])
        for change in (dict(slot='a'), dict(model='OPD9999'), dict(disk_bytes=0), dict(mode='live')):
            profile(self.source, **change)
            with self.assertRaises(ValueError):
                ip.probe(self.source)
        profile(self.source)
        boot = self.source / 'boot_a.img'
        boot.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'boot_a'):
            ip.probe(self.source)
        boot.unlink()
        boot.symlink_to('boot_b.img')
        with self.assertRaisesRegex(ValueError, 'regular'):
            ip.probe(self.source)

    def test_backup_and_rollback(self):
        sha = self.save()
        result = backup.verify_backup(self.dest, sha)
        self.assertEqual(result['mode'], 'simulation')
        self.assertFalse(result['current_backup'])
        self.assertFalse(result['writes_enabled'])
        with self.assertRaises(FileExistsError):
            backup.create_backup(self.dest, self.source)
        no_op = backup.restore_preflight(self.dest, sha, self.source)
        self.assertEqual(no_op['action'], 'already-matches')
        with self.assertRaisesRegex(ValueError, 'mixed'):
            backup.restore_preflight(self.dest, sha)
        (self.source / 'boot_b.img').write_bytes(b'boot-v2')
        with self.assertRaisesRegex(ValueError, 'separate current'):
            backup.restore_preflight(self.dest, sha, self.source)
        current = self.dest.parent / 'current'
        other = backup.create_backup(current, self.source)
        params = dict(current_destination=current, current_manifest_sha256=other['manifest_sha256'])
        check = backup.restore_preflight(self.dest, sha, self.source, **params)
        self.assertEqual(check['scope'], 'boot_b')
        self.assertFalse(check['writes_enabled'])
        self.assertEqual((self.source / 'boot_b.img').read_bytes(), b'boot-v2')
        (self.source / 'metadata.bin').write_bytes(metadata(seed(), generation=3))
        with self.assertRaisesRegex(ValueError, 'stale'):
            backup.restore_preflight(self.dest, sha, self.source, **params)

    def test_unified_never_reads_legacy_metadata_or_writes_backup(self):
        # Neither file is needed to reject the new layout, even with a torn header.
        (self.source / 'metadata.bin').unlink()
        (self.source / 'boot_b.img').unlink()
        with patch.object(backup, '_write_new', side_effect=AssertionError('unexpected write')):
            for header in unified_headers():
                (self.source / 'root-header.bin').write_bytes(header)
                with self.assertRaisesRegex(ValueError, '统一系统盘'):
                    backup.create_backup(self.dest, self.source)
                self.assertFalse(self.dest.exists())

    def test_unified_snapshots_cannot_enter_old_layout_parser(self):
        files = {key: (self.source / key).read_bytes() for key in ip.SNAPSHOT}
        with patch.object(ip, 'inspect_boot', side_effect=AssertionError('unexpected boot decode')), \
                patch.object(layout, 'preview', side_effect=AssertionError('unexpected legacy preview')):
            for header in unified_headers():
                files['root-header.bin'] = header
                with self.assertRaisesRegex(ValueError, '统一系统盘'):
                    ip.validate_snapshot(files)
            files['root-header.bin'] = manifest()
            files['metadata.bin'] = store.store_header(store.PAGES, 11) + files['metadata.bin'][layout.BLOCK:]
            with self.assertRaisesRegex(ValueError, '统一系统盘'):
                ip.validate_snapshot(files)

    def test_failed_backup_has_no_manifest(self):
        with patch.object(backup, 'probe', return_value={'changed': True}):
            with self.assertRaisesRegex(ValueError, 'source changed'):
                self.save()
        self.assertFalse((self.dest / 'manifest.json').exists())

    def test_wrong_digest_and_corruption(self):
        sha = self.save()
        with self.assertRaisesRegex(ValueError, 'manifest digest'):
            backup.verify_backup(self.dest, '0' * 64)
        (self.dest / 'boot_b.img').write_bytes(b'boot-v2')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            backup.verify_backup(self.dest, sha)

    def test_slot_unknown_rejects_preflight(self):
        profile(self.source, slot=None)
        sha = self.save()
        with self.assertRaisesRegex(ValueError, 'explicit Android B'):
            backup.restore_preflight(self.dest, sha, self.source)

    def test_different_device(self):
        sha = self.save()
        p, b = gpt_pair()
        (self.source / 'gpt-primary.img').write_bytes(p)
        (self.source / 'gpt-backup.img').write_bytes(b)
        with self.assertRaisesRegex(ValueError, 'wrong device'):
            backup.restore_preflight(self.dest, sha, self.source)

    def test_malformed_gpt(self):
        path = self.source / 'gpt-primary.img'
        data = bytearray(path.read_bytes())
        data[8192] ^= 1
        path.write_bytes(data)
        with self.assertRaises(ValueError):
            self.save()
        self.assertFalse(self.dest.exists())


class LinuxInventory(unittest.TestCase):
    """Exercise Linux discovery against temporary sysfs/proc text files only."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.dt = self.base / 'sys/firmware/devicetree/base'
        self.proc = self.base / 'proc'
        self.nodes = self.base / 'sys/class/block'
        self.nodes.mkdir(parents=True)
        for target in (patch.object(ip, 'Path', lambda name: self.base / name.lstrip('/')),
                       patch.object(ip.platform, 'system', return_value='Linux'),
                       patch.object(ip.platform, 'machine', return_value='aarch64'),
                       patch.object(ip, '_block', side_effect=AssertionError('hardware access'))):
            target.start()
            self.addCleanup(target.stop)
        self.put(self.proc / 'self/mountinfo', '2 1 0:2 / / rw - rootfs rootfs rw\n')

    def put(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def test_linux_identity_and_handoff(self):
        self.put(self.dt / 'model', 'OnePlus Pad 3 Pro (OPD2513)\0')
        self.put(self.dt / 'compatible', 'oneplus,iceland-cn\0qcom,kaanapali\0')
        self.put(self.dt / 'chosen/u-boot,version', '2026.10-rc5\0')
        self.put(self.dt / 'chosen/u-boot,abl-boot-mode', 'normal\0')
        self.put(self.proc / 'sys/kernel/random/boot_id', str(uuid.uuid4()))
        self.put(self.proc / 'cmdline', 'rdinit=/rescue/mainline-init ice.abl_slot=b')
        report = ip._identity()
        self.assertNotIn('disk_bytes', report)
        self.assertEqual((report['slot'], report['boot_environment']), ('b', 'uboot-ram'))
        self.put(self.proc / 'bootconfig', 'androidboot.slot_suffix = "_a"')
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            ip._identity()
        self.put(self.dt / 'model', 'Unknown tablet\0')
        with self.assertRaisesRegex(ValueError, 'device tree'):
            ip._identity()

    def devices(self):
        for name, number, labels in [('sdb', 16, ('userdata', 'unixnu')),
                                     ('sdf', 80, ('boot_a', 'boot_b'))]:
            disk = self.base / 'sys/devices/platform/1d84000.ufs/block' / name
            self.put(disk / 'size', str(ip.DISK_BYTES // 512))
            self.put(disk / 'queue/logical_block_size', '4096')
            self.put(disk / 'removable', '0')
            self.put(disk / 'dev', f'8:{number}')
            (disk / 'holders').mkdir()
            for idx, label in enumerate(labels, 1):
                part = disk / f'{name}{idx}'
                self.put(part / 'partition', str(idx))
                self.put(part / 'uevent', f'PARTNAME={label}\n')
                self.put(part / 'dev', f'8:{number + idx}')
                if label == 'unixnu':
                    self.put(part / 'size', str(layout.MACOS_BYTES // 512))
                    self.put(part / 'start', str(layout.MACOS_FIRST * layout.BLOCK // 512))
                (part / 'holders').mkdir()
                (self.nodes / part.name).symlink_to(part)

    def test_reordered_scsi_and_ambiguous_inventory(self):
        self.devices()
        with patch.object(ip, '_block', return_value=manifest()):
            self.assertEqual(ip._devices()['unixnu'].name, 'sdb2')
        self.put(self.proc / 'self/mountinfo', '7 2 8:82 / /mnt rw - ext4 /dev/sdf2 rw\n')
        with self.assertRaisesRegex(ValueError, 'mounted'):
            ip._devices()
        (self.nodes / 'alias').symlink_to(self.nodes / 'sdf2')
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            ip._devices()

    def test_unified_stops_fresh_resume_and_maintenance_at_partition_header(self):
        self.devices()
        node = (self.nodes / 'sdb2').resolve()
        identity = dict(slot='b', boot_environment='uboot-ram')
        with patch.object(ip, '_identity', return_value=identity), \
                patch.object(fresh.center, 'Path', lambda name: self.base / str(name).lstrip('/')), \
                patch.object(os, 'pwrite', side_effect=AssertionError('unexpected write')), \
                patch.object(fresh.tx, 'install', side_effect=AssertionError('unexpected install')):
            for header in unified_headers():
                for action in (fresh.inventory, ip._live, fresh.center.Store().inspect):
                    with patch.object(ip, '_block', return_value=header) as read:
                        with self.assertRaisesRegex(ValueError, '统一系统盘'):
                            action()
                        read.assert_called_once_with(node, 0, layout.BLOCK)

    def test_stock_discovery_never_probes_userdata_for_a_volume_header(self):
        self.devices()
        (self.nodes / 'sdb2').unlink()
        self.assertNotIn('unixnu', ip._devices(allow_stock=True))

    def test_only_android_survey_can_discover_another_capacity(self):
        self.devices()
        disk = (self.nodes / 'sdb1').resolve().parent
        self.put(disk / 'size', str(ip.DISK_BYTES // 1024))
        with self.assertRaises(ValueError):
            ip._devices(allow_stock=True, survey=True)
        (self.nodes / 'sdb2').unlink()
        with self.assertRaises(ValueError):
            ip._devices(allow_stock=True)
        parts = ip._devices(allow_stock=True, survey=True)
        self.assertEqual(ip._capacity(parts['userdata'].parent), ip.DISK_BYTES // 2)
        self.put(disk / 'queue/logical_block_size', '512')
        with self.assertRaises(ValueError):
            ip._devices(allow_stock=True, survey=True)


@unittest.skipUnless(os.getenv('ICELAND_HISTORY_WORKSPACE'), 'set ICELAND_HISTORY_WORKSPACE for private fixtures')
class HistoricalInputs(unittest.TestCase):
    def test_historical_simulation(self):
        with tempfile.TemporaryDirectory() as test:
            root = Path(test)
            src = history_fixture(root / 'history', os.environ['ICELAND_HISTORY_WORKSPACE'])
            status = ip.probe(src)
            self.assertEqual(status['installed_version'], 'plus32-gmem')
            self.assertEqual(status['layout']['data_bytes'], 283 << 30)
            self.assertEqual(status['layout']['tail_after_data_bytes'], 778203136)
            result = backup.create_backup(root / 'copy', src)
            self.assertFalse(result['current_backup'])
            check = backup.restore_preflight(root / 'copy', result['manifest_sha256'], src)
            self.assertEqual(check['action'], 'already-matches')
            self.assertFalse(check['writes_enabled'])
            with (src / 'boot_b.img').open('r+b') as output:
                output.seek(40 << 20)
                output.write(b'bad')
            with self.assertRaisesRegex(ValueError, 'boot_b'):
                ip.probe(src)


if __name__ == '__main__':
    unittest.main()
