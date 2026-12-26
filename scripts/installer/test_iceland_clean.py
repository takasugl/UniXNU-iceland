# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Clean first-install tests. No existing installation, account or device inputs."""
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid
import zlib

import iceland_clean as clean
import iceland_layout as layout

B = layout.BLOCK


def seed(number, volume=clean.VOLUME_UUID):
    """Minimal checksum/geometry fixtures. Deliberately not mountable APFS images."""
    pages = {}
    for index, kind, magic in ((0, 1, b'NXSB'), (4, 13, b'APSB')):
        b = bytearray(B)
        struct.pack_into('<QQII4s', b, 8, 1 if not index else 17, 8, kind, 0, magic)
        if not index:
            struct.pack_into('<IQ', b, 36, B, layout.DATA_PAGES)
            b[72:88] = uuid.UUID(int=number, version=4).bytes
            struct.pack_into('<Q', b, 184, 17)
        else:
            b[240:256] = uuid.UUID(volume).bytes
        b[:8] = clean._checksum(b)
        pages[index] = bytes(b)
    pages[12] = b'constant'.ljust(B, b'\0')
    pages[25 if number == 1 else layout.DATA_PAGES - 1] = bytes([number]) * B
    return (struct.pack('<8sIIQQ', b'DBRDISK1', 1, B, layout.DATA_BYTES, len(pages))
            + b''.join(struct.pack('<QQ', i * B, B) for i in pages) + b''.join(pages.values()))


class CleanTests(unittest.TestCase):
    def test_real_profile_root_header(self):
        block = clean.root_header()
        layout.check_root(block)
        self.assertEqual(block[-32:].hex(), layout.ROOT_DIGEST)
        self.assertEqual(struct.unpack_from('<Q', block, 16)[0], 17466130432)

    def test_root_roundtrip_and_corruption(self):
        with tempfile.TemporaryDirectory() as name:
            p = Path(name)
            rows = []
            for label in ('OS', 'SystemOS', 'App'):
                payload = label.encode().ljust(4096, b'x')
                (p / label).write_bytes(payload)
                rows.append((label, label, len(payload), hashlib.sha256(payload).hexdigest()))
            with patch.object(clean, 'WINDOWS', rows), patch.object(layout, 'check_root'):
                output = p / 'root.img'
                clean.make_root(p, output)
                clean.verify_root(output)
                with self.assertRaises((FileExistsError, ValueError)):
                    clean.make_root(p, output)
                with output.open('r+b') as stream:
                    stream.seek(1 << 20)
                    stream.write(b'!')
                with self.assertRaises(ValueError):
                    clean.verify_root(output)
                (p / 'App').write_bytes(bytes(B))
                with self.assertRaises(ValueError):
                    clean.make_root(p, p / 'bad.img')
                self.assertFalse((p / 'bad.img').exists())

    def test_real_delta_including_cleared_and_last_page(self):
        base, personal, root = seed(1), seed(2), clean.root_header()
        meta, present, profile = clean.build(base, root, personal)
        self.assertEqual(clean.validate(base, root, meta, present), profile)
        self.assertEqual(len(meta), 2265 * B)
        self.assertEqual(profile['present_pages'], 3)
        self.assertEqual(struct.unpack_from('<II', meta, 56), (2, zlib.crc32(meta[:60])))
        pages = dict(clean.overlay_pages(meta, present))
        self.assertEqual(list(pages), [0, 25, layout.DATA_PAGES - 1])
        self.assertEqual(pages[25], bytes(B))
        self.assertEqual(pages[layout.DATA_PAGES - 1], b'\x02' * B)
        self.assertEqual(profile['data_identity'], layout.packed.seed_identity(*layout.packed.regions(personal)))
        layout.check_existing_data(base, meta, expected_seed=profile['seed_identity'])

    def test_reject_legacy_unchanged_or_invalid_apfs(self):
        a, b, root = seed(1), seed(2), clean.root_header()
        for invalid in (a, seed(2, str(uuid.uuid4())), b[:100], b[:100] + b'!' + b[101:]):
            with self.assertRaises(ValueError):
                clean.build(a, root, invalid)
        with patch.object(layout, 'SEED_ID', layout.packed.seed_identity(*layout.packed.regions(a))):
            with self.assertRaises(ValueError):
                clean.build(a, root, b)
        with self.assertRaises(ValueError):
            clean.build(a, bytes(B), b)

    def test_refuse_torn_or_unbound_initial_records(self):
        a, b, root = seed(1), seed(2), clean.root_header()
        meta, present, profile = clean.build(a, root, b)
        for offset in (0, 60, 64, B, B + 1):
            damaged = bytearray(meta)
            damaged[offset] ^= 1
            with self.assertRaises(ValueError):
                clean.validate(a, root, bytes(damaged), present)
        for payload in (present[:-1], present + bytes(B), bytes(len(present))):
            with self.assertRaises(ValueError):
                clean.validate(a, root, meta, payload)
        with self.assertRaises(ValueError):
            clean.validate(a, root, meta, present[:-1] + b'x', expected=profile)

    def test_no_account_bits_for_base_seed_or_auto_login(self):
        with patch.object(clean, '_mac_preflight'), patch.object(clean.subprocess, 'run') as run:
            for account in (False, True):
                clean._generate(Path('/fixture'), Path('/test-output'), account)
                args = run.call_args.args[0]
                self.assertEqual('--interactive-user' in args, account)
                self.assertEqual('--skip-setup' in args, account)
                self.assertNotIn('--auto-login', args)
                self.assertNotIn('--user', args)
                self.assertIn('283', args)

    def test_policy_is_pinned_and_no_longer_accepts_old_installations(self):
        source = (b'constexpr uint8_t kGrownIdentity[32] = {\n    0x00\n};\n'
                  b'return pages == kOld ? kOldIdentity : pages == kGrown ? kGrownIdentity : nullptr;')
        with patch.object(clean, 'POLICY_SHA256', hashlib.sha256(source).hexdigest()):
            policy = clean.policy_header(seed(1), source)
            self.assertNotIn(b'pages == kOld', policy)
            self.assertIn(b'pages == kGrown ? kGrownIdentity : nullptr;', policy)
            expected = layout.packed.seed_identity(*layout.packed.regions(seed(1)))
            self.assertIn(','.join(f'0x{n:02x}' for n in bytes.fromhex(expected)[:16]).encode(), policy)
            with self.assertRaises(ValueError):
                clean.policy_header(seed(1), source + b'!')

    def test_native_validation_detaches_on_failure(self):
        attach = {'system-entities': [{'dev-entry': '/dev/disk1234', 'content-hint': 'Apple_APFS'}]}
        with tempfile.TemporaryDirectory() as folder, patch.object(
                clean.subprocess, 'check_output', return_value=plistlib.dumps(attach)) as mount, patch.object(
                    clean.subprocess, 'run', side_effect=[subprocess.CalledProcessError(1, 'fsck'), None]) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                clean._check_apfs(seed(1), Path(folder))
            self.assertIn('-readonly', mount.call_args.args[0])
            self.assertIn('-nomount', mount.call_args.args[0])
            self.assertEqual(run.call_args_list[0].args[0], ['/sbin/fsck_apfs', '-n', '/dev/rdisk1234'])
            self.assertEqual(run.call_args_list[1].args[0], ['hdiutil', 'detach', '/dev/disk1234'])

    def test_fresh_private_output_and_readback(self):
        def generate(directory, path, account):
            path.write_bytes(seed(2 if account else 1))
        with tempfile.TemporaryDirectory() as tmp, patch.object(clean, '_generate', generate), patch.object(
                clean, '_check_apfs') as check:
            directory = Path(tmp)
            base, private = directory / 'BASE.dbr', directory / 'private'
            clean.make_seed(directory, base)
            profile = clean.make_account(directory, base, private)
            self.assertEqual(check.call_count, 2)
            self.assertEqual(clean.verify(base, private), profile)
            self.assertEqual({p.name for p in directory.iterdir()}, {'BASE.dbr', 'private'})
            self.assertEqual({p.name for p in private.iterdir()}, {'metadata.bin', 'present.bin', 'profile.json'})
            self.assertEqual(private.stat().st_mode & 0o777, 0o700)
            for path in private.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises((FileExistsError, ValueError)):
                clean.make_account(directory, base, private)
            (private / 'profile.json').write_text(json.dumps(dict(profile, present_pages=1)))
            with self.assertRaises(ValueError):
                clean.verify(base, private)

    def test_no_publish_without_native_validation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                clean, '_generate', lambda directory, path, account: path.write_bytes(seed(1))), patch.object(
                    clean, '_check_apfs', side_effect=ValueError('not APFS')):
            with self.assertRaises(ValueError):
                clean.make_seed(Path(tmp), Path(tmp) / 'base')
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_no_account_mixin_or_automatic_login(self):
        with tempfile.TemporaryDirectory() as tmp:
            point = Path(tmp)
            db = point / 'private/var/db'
            local = db / 'dslocal/nodes/Default'
            for folder in ('users', 'groups'):
                (local / folder).mkdir(parents=True)
            for group in ('admin', 'staff'):
                (local / 'groups' / (group + '.plist')).write_bytes(plistlib.dumps({
                    'users': ['fixture'], 'groupmembers': ['fixture-guid']}))
            clean._account_records(point, False)
            with self.assertRaises(ValueError):
                clean._account_records(point, True)
            (local / 'users/fixture.plist').write_bytes(plistlib.dumps({
                'name': ['fixture'], 'home': ['/Users/fixture'], 'uid': ['501'],
                'generateduid': ['fixture-guid'], 'ShadowHashData': [b'fixture']}))
            (db / '.AppleSetupDone').touch()
            with self.assertRaises(ValueError):
                clean._account_records(point, False)
            with self.assertRaises(ValueError):
                clean._account_records(point, True)
            home = point / 'Users/fixture'
            home.mkdir(parents=True)
            (home / '.skipbuddy').touch()
            clean._account_records(point, True)
            (point / 'private/etc').mkdir()
            (point / 'private/etc/kcpassword').touch()
            with self.assertRaises(ValueError):
                clean._account_records(point, True)
            (point / 'private/etc/kcpassword').unlink()
            (local / 'groups/admin.plist').write_bytes(plistlib.dumps({'users': [], 'groupmembers': []}))
            with self.assertRaises(ValueError):
                clean._account_records(point, True)

    def test_private_records_cannot_point_outside_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            point = Path(tmp)
            (point / 'private').symlink_to(point.parent)
            with self.assertRaises(ValueError):
                clean._account_records(point, False)


if __name__ == '__main__':
    unittest.main()
