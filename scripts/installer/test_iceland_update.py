#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests: disposable Ed25519 keys, synthetic board layout and mocked HTTP."""
import email.message
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request

import iceland_sign as signer
import iceland_update as up


def fake_boot(*, extra=0, board=b'opd2513', pad=0):
    image = bytearray(up.SHIM + up.UEFI + up.ESP + extra)
    struct.pack_into('<QQ', image, 8, 0xa7100000, len(image))
    image[56:60] = b'ARM\x64'
    struct.pack_into('<Q4s', image, up.SHIM + 32, up.UEFI, b'_FVH')
    fat = up.SHIM + up.UEFI
    struct.pack_into('<H', image, fat + 11, 512)
    struct.pack_into('<I', image, fat + 32, up.ESP // 512)
    image[fat+71:fat+90] = b'ICELANDESP FAT32   '
    image[fat+510:fat+512] = b'\x55\xaa'
    dtb = bytearray(40) + b'oneplus,' + board + b'\0oneplus,iceland\0'
    struct.pack_into('>II', dtb, 0, 0xd00dfeed, len(dtb))
    kernel = gzip.compress(image) + dtb
    header = bytearray(4096)
    struct.pack_into('<8s9I', header, 0, b'ANDROID!', len(kernel), 0, 0, 1584, 0, 0, 0, 0, 4)
    struct.pack_into('<I', header, 1580, 4096)
    return header + kernel + bytearray((-len(kernel)) % 4096 + 4095) + bytes([pad])


class Reply(io.BytesIO):
    def __init__(self, data, length=None):
        super().__init__(data)
        self.status = 200
        self.headers = email.message.Message()
        if length is not None:
            self.headers['Content-Length'] = str(length)


class SignedUpdateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        # Real framing and streaming checks, with a smaller dummy FAT volume.
        patch = mock.patch.multiple(up, UEFI=4096, ESP=2 * up.MIB)
        patch.start()
        self.addCleanup(patch.stop)
        self.key = self.root / 'signing.key'
        self.pub = self.root / 'trusted.pem'
        self.make_key(self.key, self.pub)
        self.src = self.root / 'source.img'
        self.src.write_bytes(fake_boot())
        self.release = self.root / 'r37'
        self.cache = self.root / 'cache'
        self.meta = signer.sign(image=self.src, key=self.key, version=37, out=self.release)
        self.manifest = self.release / 'manifest.json'
        self.sig = self.release / 'manifest.sig'
        self.boot = self.release / 'boot.img'
        self.kw = dict(current=36, public_key=self.pub, offline=self.release)

    @staticmethod
    def make_key(key, pub):
        up._openssl('genpkey', '-algorithm', 'ED25519', '-out', key)
        key.chmod(0o600)
        up._openssl('pkey', '-in', key, '-pubout', '-out', pub)

    def resign(self, raw):
        self.manifest.write_bytes(raw)
        self.sig.write_bytes(up._openssl('pkeyutl', '-sign', '-rawin', '-inkey', self.key,
                                         '-in', self.manifest))

    def test_round_trip(self):
        self.assertEqual(up.check(**self.kw)['status'], 'available')
        (self.release / 'other').write_bytes(b'untrusted')
        result = up.stage(self.cache, **self.kw, expected_sha256=self.meta['sha256'])
        self.assertEqual(result['status'], 'staged')
        self.assertEqual(Path(result['path']).read_bytes(), self.src.read_bytes())
        folder = Path(result['directory'])
        self.assertEqual({p.name for p in folder.iterdir()}, {'manifest.json', 'manifest.sig', 'boot.img'})
        self.assertEqual(up.verify(folder, current=36, public_key=self.pub)['status'], 'verified')
        Path(result['path']).write_bytes(bytes(self.meta['size']))
        with self.assertRaisesRegex(up.UpdateError, 'sha256'):
            up.verify(folder, current=36, public_key=self.pub)

    def test_maintenance_is_separate(self):
        other = self.root / 'other'
        self.src.write_bytes(b'opaque maintenance bytes')
        signer.sign(image=self.src, key=self.key, version=38, kind='maintenance', out=other)
        with self.assertRaises(up.UpdateError):
            up.check(**dict(self.kw, offline=other))
        result = up.stage(self.cache, **dict(self.kw, offline=other, kind='maintenance'))
        self.assertEqual(Path(result['path']).name, 'maintenance.img')
        self.assertEqual(up.LIMITS['maintenance'], 192 * up.MIB)
        self.assertEqual(up.LIMITS['boot'], 68 * up.MIB)

    def test_replay_and_pin(self):
        for action in (up.check, lambda **kw: up.stage(self.cache, **kw)):
            self.assertEqual(action(**dict(self.kw, current=37))['status'], 'current')
            with self.assertRaisesRegex(up.UpdateError, 'downgrade'):
                action(**dict(self.kw, current=38))
        with self.assertRaisesRegex(up.UpdateError, 'already installed'):
            up.verify(self.release, current=37, public_key=self.pub)
        with self.assertRaisesRegex(up.UpdateError, 'changed'):
            up.stage(self.cache, **self.kw, expected_sha256='0' * 64)
        self.assertFalse(self.cache.exists())

    def test_wrong_key_tamper_and_unsigned(self):
        other = self.root / 'other.pub'
        self.make_key(self.root / 'other.key', other)
        with self.assertRaises(up.UpdateError):
            up.check(**dict(self.kw, public_key=other))
        other.write_bytes(b'X' * 44)
        with self.assertRaisesRegex(up.UpdateError, 'Ed25519'):
            up.check(**dict(self.kw, public_key=other))
        raw = self.manifest.read_bytes()
        self.manifest.write_bytes(raw + b' ')
        with self.assertRaises(up.UpdateError):
            up.check(**self.kw)
        self.manifest.write_bytes(raw)
        self.sig.write_bytes(bytes(64))
        with self.assertRaises(up.UpdateError):
            up.check(**self.kw)
        self.sig.unlink()
        with self.assertRaises(up.UpdateError):
            up.check(**self.kw)

    def test_invalid_signed_metadata(self):
        raw = self.manifest.read_bytes()
        good = json.loads(raw)
        bad = [dict(device='OPD2403'), dict(profile='legacy'), dict(repo='foo/bar'),
               dict(version=True), dict(version=37.0), dict(version=2**31), dict(schema=True),
               dict(kind='maintenance'), dict(file='../boot.img'), dict(extra='run'),
               dict(size=0), dict(size=1), dict(size=68 * up.MIB + 4096), dict(sha256='0' * 63)]
        for change in bad:
            with self.subTest(change=change):
                self.resign(up._canonical(dict(good, **change)))
                with self.assertRaises(up.UpdateError):
                    up.check(**self.kw)
        self.resign(b'{"version":37,' + raw[1:])
        with self.assertRaisesRegex(up.UpdateError, 'repeated'):
            up.check(**self.kw)
        self.resign(json.dumps(good, indent=2).encode())
        with self.assertRaisesRegex(up.UpdateError, 'noncanonical'):
            up.check(**self.kw)
        self.manifest.write_bytes(b'x' * 3001)
        with self.assertRaises(up.UpdateError):
            up.check(**self.kw)

    def test_symlink_fifo_and_unsafe_destination(self):
        self.boot.unlink()
        self.boot.symlink_to(self.src)
        with self.assertRaises(up.UpdateError):
            up.stage(self.cache, **self.kw)
        self.boot.unlink()
        os.mkfifo(self.boot)
        with self.assertRaises(up.UpdateError):
            up.stage(self.cache, **self.kw)
        self.cache.chmod(0o777)
        with self.assertRaisesRegex(up.UpdateError, 'unsafe staging'):
            up.stage(self.cache, **self.kw)

    def test_corrupt_image_and_short_long_files(self):
        for size in (self.meta['size'], self.meta['size'] - 1, self.meta['size'] + 1):
            self.boot.write_bytes(bytes(size))
            with self.assertRaises(up.UpdateError):
                up.stage(self.cache, **self.kw)
            self.assertEqual(list(self.cache.iterdir()), [])

    def test_signed_but_bad_board_structure(self):
        meta = json.loads(self.manifest.read_bytes())
        gzip_flag = fake_boot()
        gzip_flag[4096 + 3] = 8
        for image in (fake_boot(board=b'opd9999'), fake_boot(pad=1), fake_boot(extra=1),
                      bytes(self.meta['size']), gzip_flag):
            self.boot.write_bytes(image)
            meta.update(size=len(image), sha256=hashlib.sha256(image).hexdigest())
            self.resign(up._canonical(meta))
            with self.assertRaises(up.UpdateError):
                up.stage(self.cache, **self.kw)
            self.assertEqual(list(self.cache.iterdir()), [])

    def test_interrupted_stage_preserves_previous_copy(self):
        old = up.stage(self.cache, **self.kw)
        with mock.patch.object(up, '_write', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                up.stage(self.cache, **self.kw)
        self.assertEqual(list(self.cache.iterdir()), [Path(old['directory'])])
        self.assertEqual(Path(old['path']).read_bytes(), self.src.read_bytes())

    def test_repo_and_redirects(self):
        for repo in ('https://example.org/a', 'user/../repo', 'a/b?c', 'a/b/c', 'a/..'):
            with self.assertRaises(up.UpdateError):
                up.check(**self.kw, repo=repo)
        redirect = up._ReleaseRedirect()
        req = urllib.request.Request('https://github.com/test')
        for url in ('http://release-assets.githubusercontent.com/x', 'https://example.org/',
                    'https://a@objects.githubusercontent.com/x', 'https://objects.githubusercontent.com:80/x'):
            with self.assertRaises(up.UpdateError):
                redirect.redirect_request(req, None, 302, '', {}, url)
        url = 'https://release-assets.githubusercontent.com/github-production-release-asset/x'
        self.assertEqual(redirect.redirect_request(req, None, 302, '', {}, url).full_url, url)

    @mock.patch('urllib.request.build_opener')
    def test_only_direct_404_is_unpublished(self, opener):
        address = f'https://github.com/{up.REPO}/releases/download/opd2513-components-boot-stable/manifest.json'
        def error(code, url=address):
            return urllib.error.HTTPError(url, code, 'HTTP failure', {}, None)
        call = opener.return_value.open
        call.side_effect = error(404)
        self.assertEqual(up.check(current=36)['status'], 'unpublished')
        self.assertEqual(call.call_args[0][0].full_url, address)
        for problem in (error(403), error(404, 'https://objects.githubusercontent.com/x'),
                        [Reply(self.manifest.read_bytes()), error(404)], TimeoutError()):
            call.side_effect = problem
            with self.assertRaises(up.UpdateError):
                up.check(current=36, public_key=self.pub)

    @mock.patch('urllib.request.build_opener')
    def test_network_stage_and_bad_content_length(self, opener):
        call = opener.return_value.open
        data = self.boot.read_bytes()
        for bad in (Reply(data, len(data) + 1), Reply(data[:-1]), Reply(data + b'0')):
            call.side_effect = [Reply(self.manifest.read_bytes()), Reply(self.sig.read_bytes(), 64), bad]
            with self.assertRaises(up.UpdateError):
                up.stage(self.cache, current=36, public_key=self.pub)
            self.assertFalse(self.cache.exists() and list(self.cache.iterdir()))
        # A legacy server returning a complete image in place of the recipe
        # is rejected, even when the old image and signature are valid.
        call.side_effect = [Reply(self.manifest.read_bytes()), Reply(self.sig.read_bytes()),
                            Reply(data, len(data)), Reply(self.sig.read_bytes())]
        with self.assertRaises(up.UpdateError):
            up.stage(self.cache, current=36, public_key=self.pub)
        self.assertFalse(any('boot.img' in args[0][0].full_url for args in call.call_args_list))

    def test_signer_refuses_overwrite_or_exposed_private_key(self):
        with self.assertRaisesRegex(up.UpdateError, 'already exists'):
            signer.sign(image=self.src, key=self.key, version=38, out=self.release)
        self.key.chmod(0o644)
        with self.assertRaisesRegex(up.UpdateError, '0600'):
            signer.sign(image=self.src, key=self.key, version=38, out=self.root / 'other')


if __name__ == '__main__':
    unittest.main()
