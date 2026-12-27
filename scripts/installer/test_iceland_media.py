# SPDX-License-Identifier: BSD-2-Clause-Patent
"""First-install source verification with disposable keys, synthetic data and offline HTTP doubles."""
from contextlib import contextmanager
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import iceland_clean as clean
import iceland_firstboot as boot
import iceland_media as media
import iceland_update as update
from test_iceland_clean import seed


class MediaTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.folder = root / 'Iceland-Install'
        self.folder.mkdir()
        self.private = root / 'disposable'
        self.public = root / 'test.pub'
        update._openssl('genpkey', '-algorithm', 'ED25519', '-out', self.private)
        self.private.chmod(0o600)
        update._openssl('pkey', '-in', self.private, '-pubout', '-out', self.public)
        self.template = b'synthetic template'
        self.kit = b'ANDROID!' + bytes(4088)
        self.root = clean.root_header() + b'fixture' * 1234
        self.inputs = {'boot_a': b'a', 'boot_b': b'b', 'unlocked': True, 'successful': True, 'slot': 'b'}
        for name, data in (('template.bin', self.template), ('resident.img', self.kit), ('ROOT.img', self.root)):
            (self.folder / name).write_bytes(data)
        self.manifest = self.folder / 'manifest.json'
        self.signature = self.folder / 'manifest.sig'
        self.doc = media.describe(self.folder)
        self.sign(update._canonical(self.doc))
        self.base = seed(1)
        self.meta, self.payload, self.profile = clean.build(self.base, clean.root_header(), seed(2))
        (self.folder / 'metadata.bin').write_bytes(self.meta)
        (self.folder / 'present.bin').write_bytes(self.payload)
        (self.folder / 'personal.sha256').write_bytes(media.personal_digest(self.profile))

        def start(patcher):
            self.addCleanup(patcher.stop)
            return patcher.start()

        start(patch.multiple(media, ROOT_SHA=sha256(self.root).hexdigest(), ROOT_SIZE=len(self.root), STEP=4096))
        self.check_template = start(patch.object(boot, 'verify_template'))
        self.build = start(patch.object(boot, 'build', return_value=boot.FirstBoot(b'a', b'b', {})))
        self.extract = start(patch.object(boot, 'extract_seed', return_value=self.base))
        start(patch.object(update.urllib.request, 'build_opener', side_effect=AssertionError('network access')))

    def sign(self, data):
        self.manifest.write_bytes(data)
        self.signature.write_bytes(update._openssl('pkeyutl', '-sign', '-rawin', '-inkey',
                                                   self.private, '-in', self.manifest))

    def verify(self, **options):
        return media.verify(self.folder, self.public, self.inputs, lambda text: None, **options)

    def test_roundtrip_binds_board_and_private_data(self):
        self.assertEqual(set(self.doc['files']), {'template.bin', 'resident.img'})
        result = self.verify()
        self.assertEqual(result.proof, self.manifest.read_bytes())
        self.assertEqual(result.signature, self.signature.read_bytes())
        self.assertEqual(result.kit, self.kit)
        self.assertEqual(result.metadata, self.meta)
        self.assertEqual(result.present, self.payload)
        self.assertEqual(b''.join(data for _, data in result.chunks()), self.root)
        self.check_template.assert_called_once_with(self.template, template_sha256=sha256(self.template).hexdigest(),
                                                    kit_size=len(self.kit), kit_sha256=sha256(self.kit).hexdigest())
        self.assertEqual(self.build.call_args.kwargs['boot_b_sha256'], sha256(self.inputs['boot_b']).hexdigest())
        self.assertTrue(self.build.call_args.kwargs['successful'])
        self.assertEqual(self.verify(expected=result.identity).identity, result.identity)
        # A second, independently valid personal overlay must invalidate the confirmation.
        meta, present, replacement = clean.build(self.base, clean.root_header(), seed(3))
        (self.folder / 'metadata.bin').write_bytes(meta)
        (self.folder / 'present.bin').write_bytes(present)
        (self.folder / 'personal.sha256').write_bytes(media.personal_digest(replacement))
        with self.assertRaises(ValueError):
            self.verify(expected=result.identity)

    def test_private_data_page_corrupt_before_first_preview(self):
        # The superblocks are still correct. An arbitrary data page changed in transit.
        path = self.folder / 'present.bin'
        path.write_bytes(self.payload[:-1] + bytes([self.payload[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, '数据卷校验'):
            self.verify()
        path.write_bytes(self.payload)
        (self.folder / 'personal.sha256').unlink()
        with self.assertRaises((OSError, ValueError)):
            self.verify()

    def test_another_signed_board_requires_reconfirmation(self):
        first = self.verify()
        (self.folder / 'resident.img').write_bytes(self.kit + b'fixture')
        self.sign(update._canonical(media.describe(self.folder)))
        with self.assertRaises(ValueError):
            self.verify(expected=first.identity)

    def test_reject_prefix_suffix_or_changed_system_even_after_initial_verify(self):
        package = self.verify()
        for content in (self.root[:-1], self.root + b'!', self.root[:-1] + b'!'):
            (self.folder / 'ROOT.img').write_bytes(content)
            with self.assertRaises((ValueError, update.UpdateError)):
                list(package.chunks())
            with self.assertRaises((ValueError, update.UpdateError)):
                self.verify()

    def test_invalid_signature_fails_before_payload_and_authentic_signed_digest_is_enforced(self):
        (self.folder / 'template.bin').write_bytes(bytes(len(self.template)))
        with self.assertRaises(ValueError):
            self.verify()
        self.signature.write_bytes(bytes(64))
        with self.assertRaises(update.UpdateError):
            self.verify()
        self.check_template.assert_not_called()
        self.build.assert_not_called()

    def test_reject_wrong_or_noncanonical_signed_profiles(self):
        for field in ('device', 'repo', 'profile', 'schema', 'build', 'root', 'unknown'):
            self.sign(update._canonical(dict(self.doc, **{field: 'other'})))
            with self.assertRaises(ValueError):
                self.verify()
        self.sign(json.dumps(self.doc, indent=2).encode())
        with self.assertRaises(ValueError):
            self.verify()
        self.sign(b'{"device":"OPD2513",' + update._canonical(self.doc)[1:])
        with self.assertRaises(update.UpdateError):
            self.verify()

    def test_reject_unexpected_signed_paths_and_bad_indexes(self):
        original = self.doc['files']
        digest = original['template.bin'][1]
        bad = [None, [1], [True, digest], [0, digest], [media.BOARD['template.bin'] + 1, digest],
               [len(self.template), 'x' * 64], [len(self.template), digest, True]]
        cases = [dict(original, **{name: [1, digest]}) for name in ('../other', 'metadata.bin', 'present.bin')]
        cases += [dict(original, **{'template.bin': value}) for value in bad]
        for files in cases:
            self.sign(update._canonical(dict(self.doc, files=files)))
            with self.assertRaises(ValueError):
                self.verify()
        self.check_template.assert_not_called()

    def test_private_records_and_system_must_be_real_local_files(self):
        for name in ('template.bin', 'resident.img', 'ROOT.img', 'metadata.bin', 'present.bin'):
            path = self.folder / name
            saved = path.rename(self.folder.parent / name)
            path.symlink_to(saved)
            with self.assertRaises((OSError, ValueError, update.UpdateError)):
                self.verify()
            path.unlink()
            os.mkfifo(path)
            with self.assertRaises((ValueError, update.UpdateError)):
                self.verify()
            path.unlink()
            saved.rename(path)
        (self.folder / 'present.bin').write_bytes(self.payload[:-1])
        with self.assertRaises(ValueError):
            self.verify()

    def test_online_only_fetches_signed_board_components_and_never_private_data(self):
        names = []

        @contextmanager
        def source(repo, kind, offline, name, limit, exact):
            self.assertEqual((repo, kind, offline), (update.REPO, 'first', None))
            self.assertIn(name, ('manifest.json', 'manifest.sig'))
            names.append(name)
            yield io.BytesIO((self.folder / name).read_bytes())

        with patch.object(update, '_source', source), patch('iceland_rebuild.rebuild', return_value={
                'template.bin': self.template, 'resident.img': self.kit}) as build:
            first = self.verify(online=True)
        self.assertEqual(names, ['manifest.json', 'manifest.sig'])
        build.assert_called_once_with('first', 'first', self.manifest.read_bytes(), self.public)
        self.assertEqual(first.identity, self.verify().identity)
        with patch.object(update, '_source', side_effect=update._Unpublished), self.assertRaises(ValueError):
            self.verify(online=True)

    def test_resume_uses_exact_release_even_after_channel_change(self):
        pinned = sha256(self.manifest.read_bytes()).hexdigest()
        calls = []

        def source(repo, kind, offline, name, limit, exact):
            calls.append((kind, name))
            if kind == "first-" + pinned:
                raise update._Unpublished
            return io.BytesIO((self.folder / name).read_bytes())

        with patch.object(update, "_source", source), patch('iceland_rebuild.rebuild', return_value={}) as build:
            media.board(None, self.public, online=True, pinned=pinned)
            self.assertEqual(calls[:2], [("first-" + pinned, "manifest.json"), ("first", "manifest.json")])
            build.assert_called_once_with('first', 'first', self.manifest.read_bytes(), self.public)
            with self.assertRaisesRegex(ValueError, "版本"):
                media.board(None, self.public, online=True, pinned="0" * 64)
            with self.assertRaises(ValueError):
                media.board(None, self.public, online=True, pinned="../other")

    def test_missing_offline_source_cannot_enable_http(self):
        with self.assertRaises(ValueError):
            media.board(None, self.public, online=False)
        for value in (1, 'on', None):
            with self.assertRaises(ValueError):
                media.board(self.folder, self.public, online=value)

    def test_kit_format_and_kernel_binding_errors_stop_before_build(self):
        with patch.object(boot, 'verify_template', side_effect=ValueError('wrong kit')):
            with self.assertRaises(ValueError):
                self.verify()
        (self.folder / 'resident.img').write_bytes(bytes(len(self.kit)))
        self.sign(update._canonical(media.describe(self.folder)))
        with self.assertRaises(ValueError):
            self.verify()
        self.build.assert_not_called()
