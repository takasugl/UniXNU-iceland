# SPDX-License-Identifier: BSD-2-Clause-Patent
"""First-install media tests with synthetic local files. No devices or account credentials."""
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import zipfile

from linux import prepare
import iceland_clean as clean
import iceland_firstboot as boot
import iceland_media as media
import iceland_update as update
from test_iceland_clean import seed


class PrepareTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.board, self.images, self.target = root / 'signed', root / 'images', root / 'target'
        for folder in (self.board, self.images, self.target):
            folder.mkdir()
        self.destination = self.target / 'Iceland-Install'
        self.key = root / 'release.pub'
        self.key.write_bytes(b'fixture pubkey')
        (self.board / 'resident.img').write_bytes(b'ANDROID!' + bytes(4088))
        (self.board / 'template.bin').write_bytes(b'clean-template')
        (self.board / 'do-not-copy').write_bytes(b'not in signed manifest')
        self.manifest = update._canonical(media.describe(self.board))
        (self.board / 'manifest.json').write_bytes(self.manifest)
        (self.board / 'manifest.sig').write_bytes(b'X' * 64)
        self.root = b'fixture root' * 4096

        def authenticate(raw, sig, key):
            if key != self.key or raw != self.manifest or sig != b'X' * 64:
                raise update.UpdateError('bad signature')

        def generate(images, path, account):
            self.assertEqual(images, self.images)
            self.assertTrue(account)
            path.write_bytes(seed(2))

        def mock(obj, attr, **kwargs):
            p = patch.object(obj, attr, **kwargs)
            self.addCleanup(p.stop)
            return p.start()

        self.auth = mock(update, '_authenticate', side_effect=authenticate)
        self.generate = mock(clean, '_generate', side_effect=generate)
        mock(clean, '_check_apfs')
        mock(boot, 'verify_template')
        mock(boot, 'extract_seed', return_value=seed(1))
        mock(media, 'ROOT_SIZE', new=len(self.root))
        mock(media, 'ROOT_SHA', new=hashlib.sha256(self.root).hexdigest())
        self.make_root = mock(clean, 'make_root', side_effect=lambda images, out: out.write_bytes(self.root))

    def run_prepare(self):
        return prepare.prepare(self.images, self.board, self.key, self.target, progress=lambda text: None)

    def test_only_verified_files_and_personal_checksum(self):
        path = self.run_prepare()
        self.assertEqual(path, self.destination)
        self.assertEqual({f.name for f in path.iterdir()}, {
            'ROOT.img', 'metadata.bin', 'present.bin', 'personal.sha256', 'template.bin',
            'resident.img', 'manifest.json', 'manifest.sig'})
        self.assertEqual((path / 'ROOT.img').read_bytes(), self.root)
        self.assertEqual((path / 'manifest.json').read_bytes(), self.manifest)
        self.assertEqual((path / 'manifest.sig').read_bytes(), b'X' * 64)
        self.assertEqual(self.auth.call_count, 2)
        self.assertEqual(self.generate.call_count, 1)
        expected = clean.build(seed(1), clean.root_header(), seed(2))[-1]
        self.assertEqual((path / 'personal.sha256').read_bytes(), media.personal_digest(expected))
        clean.validate(seed(1), clean.root_header(), (path / 'metadata.bin').read_bytes(),
                       (path / 'present.bin').read_bytes(), expected=expected)

    def test_prior_path_and_symlinks_fail_before_account(self):
        (self.target / 'Iceland-Original').mkdir()
        with self.assertRaises(ValueError):
            self.run_prepare()
        (self.target / 'Iceland-Original').rmdir()
        self.destination.mkdir()
        with self.assertRaises((ValueError, FileExistsError)):
            self.run_prepare()
        self.destination.rmdir()
        self.destination.symlink_to(self.target / 'missing')
        with self.assertRaises((ValueError, FileExistsError)):
            self.run_prepare()
        self.destination.unlink()
        link = self.target.parent / 'other'
        link.symlink_to(self.target)
        with self.assertRaises(ValueError):
            prepare.prepare(self.images, self.board, self.key, link)
        self.generate.assert_not_called()

    def test_assistant_target_is_rechecked_before_account_and_before_copy(self):
        from linux import install
        pin = '1' * 64
        for results, count in [(['2' * 64], 0), ([pin, '2' * 64], 1)]:
            with patch.object(install, 'usb_volume', side_effect=results), self.assertRaisesRegex(ValueError, '安装盘已更换'):
                prepare.prepare(self.images, self.board, self.key, self.target, usb_id=pin, progress=lambda s: None)
            self.assertEqual(self.generate.call_count, count)
            self.assertFalse(self.destination.exists())

    def test_reserves_space_for_backup_and_rejects_small_volume(self):
        available = media.ROOT_SIZE + clean.META_BYTES + clean.MAX_PRESENT + (10 << 20)
        real = prepare.shutil.disk_usage
        with patch.object(prepare.shutil, 'disk_usage',
                          side_effect=lambda path: real(path)._replace(free=available) if path == self.target
                          else real(path)):
            with self.assertRaises(ValueError):
                self.run_prepare()
        self.generate.assert_not_called()

    def test_bad_board_refused_before_account(self):
        (self.board / 'template.bin').write_bytes(b'broken-content')
        with self.assertRaises((ValueError, update.UpdateError)):
            self.run_prepare()
        self.generate.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_bad_signature_and_embedded_key(self):
        self.key = self.board / 'from-kit.pub'
        self.key.write_bytes(b'fixture pubkey')
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.key = self.board.parent / 'release.pub'
        (self.board / 'manifest.sig').write_bytes(bytes(64))
        with self.assertRaises(update.UpdateError):
            self.run_prepare()
        self.generate.assert_not_called()

    def test_no_ready_directory_with_corrupt_root(self):
        self.make_root.side_effect = lambda images, out: out.write_bytes(bytes(len(self.root)))
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertFalse((self.destination / 'manifest.json').exists())

    def test_no_publication_if_creation_fails(self):
        self.generate.side_effect = ValueError('account creation failed')
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertFalse(self.destination.exists())

    def test_images_do_not_open_an_ipsw_or_use_environment_url(self):
        with patch.dict(os.environ, UNIXNU_IPSW='https://invalid.example/'), patch.object(
                prepare, '_from_ipsw', side_effect=AssertionError('unexpected IPSW access')):
            self.run_prepare()

    def test_exactly_one_input_before_account(self):
        for images, local, apple in [(None, None, False), (self.images, None, True),
                                     (self.images, self.key, False), (None, self.key, True)]:
            with self.assertRaises(ValueError):
                prepare.prepare(images, self.board, self.key, self.target, ipsw_path=local, apple=apple)
        self.generate.assert_not_called()


class SourceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        self.local = self.work / 'fixture.ipsw'
        manifest = b'synthetic manifest'
        self.encrypted = b'test archive'
        self.plain = b'U' * 4096
        self.member = ('OS', 'fixture.dmg.aea', len(self.encrypted), len(self.encrypted),
                       hashlib.sha256(self.encrypted).hexdigest())
        with zipfile.ZipFile(self.local, 'w') as z:
            z.writestr('BuildManifest.plist', manifest)
            z.writestr(self.member[1], self.encrypted)

        def mock(obj, attr, **kwargs):
            p = patch.object(obj, attr, **kwargs)
            self.addCleanup(p.stop)
            return p.start()

        mock(prepare, 'IPSW_BYTES', new=self.local.stat().st_size)
        mock(prepare, 'MANIFEST', new=(len(manifest), len(manifest), hashlib.sha256(manifest).hexdigest()))
        mock(prepare, 'MEMBERS', new=(self.member,))
        mock(clean, 'WINDOWS', new=(('OS', 'fixture.dmg', len(self.plain), hashlib.sha256(self.plain).hexdigest()),))
        mock(prepare, '_profile', return_value={'build': '26C5035r'})
        self.reader = MagicMock()
        self.reader.info.return_value = self.member[1:4]

        def make(ctx, spec):
            self.reader.cache = ctx.out_root / 'ipsw' / '26C5035r'
            return self.reader

        def write(name, data):
            self.reader.cache.mkdir(parents=True, exist_ok=True)
            path = self.reader.cache / name
            path.write_bytes(data)
            return path

        self.reader.extract.side_effect = lambda component: write(self.member[1], self.encrypted)
        self.reader.disk_image.side_effect = lambda component: write('fixture.dmg', self.plain)
        self.factory = mock(prepare.ipsw, 'Ipsw', side_effect=make)
        self.ranges = mock(prepare.ipsw, 'RangeFile', side_effect=lambda url: self.local.open('rb'))
        mock(prepare.ipsw.urllib.request, 'urlopen', side_effect=AssertionError('network access'))

    def read(self, apple=False):
        return prepare._from_ipsw(self.work, None if apple else self.local, apple, lambda text: None)

    def test_local_path_and_private_fresh_cache(self):
        with patch.dict(os.environ, UNIXNU_IPSW='https://invalid.example/'):
            folder = self.read()
        self.assertEqual((folder / 'fixture.dmg').read_bytes(), self.plain)
        self.assertEqual(self.factory.call_args.args[1], str(self.local))
        self.assertTrue(folder.is_relative_to(self.work))
        self.ranges.assert_not_called()
        with self.assertRaises((OSError, ValueError)):
            self.read()

    def test_apple_uses_only_pinned_release_url(self):
        self.read(True)
        self.ranges.assert_called_once_with(prepare.APPLE['url'])
        self.assertEqual(self.factory.call_args.args[1], prepare.APPLE['url'])

    def test_bad_zip_or_manifest_fails_before_upstream(self):
        self.local.write_bytes(self.local.read_bytes().replace(b'synthetic', b'corrupted'))
        with self.assertRaises(ValueError):
            self.read()
        self.factory.assert_not_called()

    def test_bad_member_or_sha_stops_before_decryption(self):
        self.encrypted = b'!' * len(self.encrypted)
        with self.assertRaises(ValueError):
            self.read()
        self.reader.disk_image.assert_not_called()

    def test_renamed_member_fails_closed(self):
        self.reader.info.return_value = ('../fixture.dmg.aea', *self.member[2:4])
        with self.assertRaises(ValueError):
            self.read()
        self.reader.extract.assert_not_called()

    def test_decrypted_sha_and_path(self):
        self.plain = bytes(len(self.plain))
        with self.assertRaises(ValueError):
            self.read()

    def test_never_echo_private_upstream_errors(self):
        def fail(component):
            print('synthetic-private-data')
            raise prepare.ipsw.Error('synthetic-private-data')
        self.reader.disk_image.side_effect = fail
        capture = io.StringIO()
        with redirect_stdout(capture), redirect_stderr(capture), self.assertRaises(ValueError) as error:
            self.read()
        self.assertNotIn('synthetic-private-data', capture.getvalue() + str(error.exception))

    def test_reject_symlink_ipsw(self):
        proxy = self.work / 'alias'
        proxy.symlink_to(self.local)
        self.local = proxy
        with self.assertRaises(ValueError):
            self.read()
        self.factory.assert_not_called()

    def test_only_use_a_new_private_cache(self):
        (self.work / 'source').symlink_to(self.work.parent)
        with self.assertRaises((ValueError, OSError)):
            self.read()
        self.factory.assert_not_called()
        (self.work / 'source').unlink()
        self.work.chmod(0o755)
        with self.assertRaises(ValueError):
            self.read()
        self.factory.assert_not_called()

    def test_upstream_cache_path_checked_before_extract(self):
        self.factory.side_effect = None
        self.factory.return_value = self.reader
        self.reader.cache = self.work.parent
        with self.assertRaises(ValueError):
            self.read()
        self.reader.extract.assert_not_called()

    def test_reject_output_outside_cache_even_if_hash_matches(self):
        outside = self.work / 'fixture.dmg'
        outside.write_bytes(self.plain)
        self.reader.disk_image.side_effect = None
        self.reader.disk_image.return_value = outside
        with self.assertRaises(ValueError):
            self.read()
