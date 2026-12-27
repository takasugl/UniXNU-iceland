# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Tablet first-install tests. All HTTP responses, AEA calls and files are synthetic."""
from email.message import Message
import hashlib
import io
import os
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

import iceland_apple as apple
from linux import prepare as host


def sha(data):
    return hashlib.sha256(data).hexdigest()


class SourceTests(unittest.TestCase):
    def test_helper_owner_on_tablet_and_unprivileged_build_smoke(self):
        with patch.object(apple, 'HELPER') as helper, patch.object(apple, 'Path') as module, \
                patch.object(apple.os, 'geteuid') as uid, patch.object(apple.runpy, 'run_path') as load, \
                patch.object(apple.ctypes, 'CDLL'), patch.object(apple.ssl, 'create_default_context') as tls, \
                patch.object(apple.urllib.request, 'build_opener'), patch.object(apple, 'HELPER_SHA', sha(b'fixture')):
            helper.read_bytes.return_value = b'fixture'
            tls.return_value.cert_store_stats.return_value = {'x509_ca': 1}
            load.return_value = {k: Mock() for k in (
                'official', 'AppleRedirect', 'metadata', 'fcs_key_pem', 'archive_key', 'decrypt')}
            for effective, builder, owner, mode, allowed in (
                    (65534, 1000, 1000, 0o644, True), (65534, 1000, 65534, 0o644, False),
                    (65534, 1000, 1000, 0o664, False), (0, 1000, 1000, 0o644, False),
                    (0, 0, 0, 0o644, True), (0, 0, 1000, 0o644, False)):
                with self.subTest(effective=effective, builder=builder, owner=owner, mode=mode):
                    load.reset_mock()
                    uid.return_value = effective
                    module.return_value.lstat.return_value.st_uid = builder
                    helper.lstat.return_value = SimpleNamespace(st_mode=0o100000 | mode, st_uid=owner, st_size=7)
                    if allowed:
                        apple.preflight()
                        load.assert_called_once()
                    else:
                        with self.assertRaises(ValueError):
                            apple.preflight()
                        load.assert_not_called()

    def test_tablet_ranges_match_host_profile(self):
        self.assertEqual((apple.URL, apple.IPSW_BYTES), (host.APPLE['url'], host.IPSW_BYTES))
        self.assertEqual(apple.RANGES[0][:3], ('BuildManifest.plist', 25403712344, host.MANIFEST[1]))
        for (_, filename, _, length, digest), (name, offset, size, compressed) in zip(
                host.MEMBERS, apple.RANGES[1:], strict=True):
            self.assertEqual((filename, length), (name, size))
            self.assertLessEqual(offset + size, host.IPSW_BYTES)
            if name.endswith('.aea'):
                self.assertEqual(digest, compressed)
        self.assertEqual(apple.HELPER.name, 'apple_aea.py')

    def test_preflight_offline_and_pinned(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(apple, 'HELPER', Path(tmp) / 'apple_aea.py'), \
                patch.object(apple.runpy, 'run_path') as load, patch.object(apple.ctypes, 'CDLL'), \
                patch.object(apple.ssl, 'create_default_context') as tls, \
                patch.object(apple.urllib.request, 'build_opener') as make:
            apple.HELPER.write_bytes(b'fixture')
            apple.HELPER.chmod(0o444)
            with self.assertRaises(ValueError):
                apple.preflight()
            load.assert_not_called()
            load.return_value = {k: Mock() for k in (
                'official', 'AppleRedirect', 'metadata', 'fcs_key_pem', 'archive_key', 'decrypt')}
            tls.return_value.cert_store_stats.return_value = {'x509_ca': 1}
            with patch.object(apple, 'HELPER_SHA', sha(b'fixture')):
                apple.preflight()
                make.return_value.open.assert_not_called()
                tls.return_value.cert_store_stats.return_value = {'x509_ca': 0}
                with self.assertRaises(ValueError):
                    apple.preflight()
                tls.return_value.cert_store_stats.return_value = {'x509_ca': 1}
                del load.return_value['archive_key']
                with self.assertRaises(ValueError):
                    apple.preflight()


class AssemblyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.output = self.work / 'ROOT.img'
        self.cache = self.work / '.apple-26C5035r'
        self.log, self.calls = [], []
        self.clear = [b'a' * 28, b'b' * 29, b'c' * 30]
        self.blobs = [b'pinned', b'first-archive-123456789', b'second-archive-1234567',
                      zlib.compress(self.clear[2])[2:-4]]
        self.windows = tuple((n, file, len(data), sha(data))
                             for (n, file, *_), data in zip(apple.clean.WINDOWS, self.clear, strict=True))
        header = bytearray(512)
        root = bytearray(640)
        struct.pack_into('<8sIIQ', header, 0, b'SHNGROOT', 1, 3, len(root))
        for i, data in enumerate(self.clear):
            start = 512 + 32 * i
            struct.pack_into('<QQ', header, 24 + 128 * i + 32, start, len(data))
            root[start:start + len(data)] = data
        root[:512] = header
        self.expected = bytes(root)
        self.api = dict(official=Mock(side_effect=self.official), metadata=Mock(return_value=(0, 0, {})),
                        fcs_key_pem=Mock(return_value=b'fixture'), archive_key=Mock(return_value=b'fixture'),
                        decrypt=Mock(side_effect=self.copy_window))
        self.reply = lambda response: response
        self.names = [name for name, *_ in apple.RANGES]
        self.ranges = []
        self.repin()
        for p in (patch.object(apple, '_context', return_value=(self.api, self.request)),
                  patch.object(apple, 'RANGES', self.ranges), patch.object(apple, 'STEP', 8),
                  patch.object(apple.time, 'sleep'), patch.object(apple.clean, 'WINDOWS', self.windows),
                  patch.object(apple.clean, 'root_header', return_value=bytes(header)),
                  patch.object(apple.media, 'ROOT_SIZE', len(root)), patch.object(apple.media, 'ROOT_SHA', sha(root))):
            p.start()
            self.addCleanup(p.stop)

    def repin(self):
        self.ranges[:] = [(name, 100 * (i + 1), len(data), sha(data))
                          for i, (name, data) in enumerate(zip(self.names, self.blobs, strict=True))]

    @staticmethod
    def official(url):
        if url != apple.URL:
            raise ValueError('fixture blocked redirect')
        return url

    def request(self, request, timeout):
        self.assertEqual(request.full_url, apple.URL)
        self.assertEqual(request.get_header('Accept-encoding'), 'identity')
        start, end = map(int, request.get_header('Range').removeprefix('bytes=').split('-'))
        self.calls.append((start, end))
        block = self.blobs[start // 100 - 1][start % 100:end % 100 + 1]
        res = io.BytesIO(block)
        res.geturl = lambda: apple.URL
        res.status = 206
        res.headers = Message()
        res.headers['Content-Range'] = f'bytes {start}-{end}/{apple.IPSW_BYTES}'
        res.headers['Content-Length'] = str(len(block))
        return self.reply(res)

    def copy_window(self, source, target, key, *, offset, progress, workers):
        i = self.names.index(Path(source).name) - 1
        self.assertEqual(Path(source).read_bytes(), self.blobs[i + 1])
        data = self.clear[i]
        with Path(target).open('r+b') as out:
            out.seek(offset)
            out.write(data)
        progress(len(data), len(data))
        return len(data), sha(data)

    def run_prepare(self):
        return apple.prepare(self.work, self.log.append)

    def test_source_probe_only_manifest_no_cache(self):
        apple.check_source(self.log.append)
        self.assertEqual(self.calls, [(100, 105)])
        self.assertFalse(any(self.work.iterdir()))
        self.api['metadata'].assert_not_called()
        self.blobs[0] = b'broken'
        with self.assertRaises(ValueError):
            apple.check_source(self.log.append)

    def test_good_root_then_verified_offline_reuse(self):
        self.assertEqual(self.run_prepare(), self.output)
        self.assertEqual(self.output.read_bytes(), self.expected)
        self.assertFalse(self.output.stat().st_mode & 0o077)
        self.assertFalse(self.cache.stat().st_mode & 0o077)
        self.assertEqual(self.api['decrypt'].call_count, 2)
        self.assertTrue(self.log)
        self.calls.clear()
        self.assertEqual(self.run_prepare(), self.output)
        self.assertEqual(self.calls, [])
        self.output.write_bytes(bytes(len(self.expected)))
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.output.read_bytes(), bytes(len(self.expected)))

    def test_restart_partial_staging_then_interrupted_publication(self):
        self.cache.mkdir(mode=0o700)
        stage = self.cache / 'ROOT.img'
        stage.write_bytes(b'incomplete')
        stage.chmod(0o600)
        self.assertEqual(self.run_prepare().read_bytes(), self.expected)
        self.assertFalse(stage.exists())
        self.calls.clear()
        os.link(self.output, stage)
        self.assertEqual(self.run_prepare().read_bytes(), self.expected)
        self.assertFalse(stage.exists())
        self.assertEqual(self.output.stat().st_nlink, 1)
        self.assertFalse(self.calls)

    def test_short_last_range_restarts_from_prior_boundary(self):
        self.cache.mkdir(mode=0o700)
        part = self.cache / self.names[1]
        part.write_bytes(self.blobs[1][:8] + b'partial')
        part.chmod(0o600)
        self.assertEqual(self.run_prepare().read_bytes(), self.expected)
        self.assertEqual(self.calls[1], (208, 215))

    def test_interrupted_resume_without_repeating_completed_prefix(self):
        def stop(res):
            if self.calls[-1][0] == 208:
                raise OSError('do not display network internals')
            return res
        self.reply = stop
        with self.assertRaises(ValueError) as caught:
            self.run_prepare()
        self.assertNotIn('network internals', str(caught.exception))
        self.assertFalse(self.output.exists())
        self.calls.clear()
        self.reply = lambda res: res
        self.assertEqual(self.run_prepare().read_bytes(), self.expected)
        self.assertEqual(self.calls[0], (208, 215))

    def test_reject_invalid_http(self):
        def change(res):
            if issue == 'wrong-source':
                res.geturl = lambda: 'https://example.invalid/fixture'
            elif issue == '200':
                res.status = 200
            elif issue == 'short':
                res.truncate(2)
            elif issue == 'long':
                res.seek(0, 2)
                res.write(b'!')
                res.seek(0)
            elif issue == 'length':
                res.headers.replace_header('Content-Length', '4')
            elif issue == 'duplicate':
                res.headers['Content-Length'] = '6'
            elif issue == 'range':
                res.headers.replace_header('Content-Range', 'bytes 0-5/6')
            elif issue == 'encoding':
                res.headers['Content-Encoding'] = 'gzip'
            elif issue == 'chunked':
                res.headers['Transfer-Encoding'] = 'chunked'
            return res
        self.reply = change
        for issue in ('wrong-source', '200', 'short', 'long', 'length', 'duplicate', 'range', 'encoding', 'chunked'):
            with self.subTest(issue=issue), self.assertRaises(ValueError):
                apple.check_source(self.log.append)

    def test_last_source_corrupt_before_any_unwrap_then_retry(self):
        original = self.blobs[-1]
        self.blobs[-1] = bytes(len(original))
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.api['metadata'].assert_not_called()
        self.assertFalse(self.output.exists())
        self.calls.clear()
        self.blobs[-1] = original
        self.assertEqual(self.run_prepare().read_bytes(), self.expected)
        self.assertEqual(self.calls[0][0], 400)

    def test_helper_credentials_never_written_or_displayed(self):
        def refuse(values, *, opener):
            if opener != self.request:
                self.fail('unexpected service opener')
            raise OSError('sensitive fixture')
        self.api['fcs_key_pem'].side_effect = refuse
        with self.assertRaises(ValueError) as caught:
            self.run_prepare()
        self.api['fcs_key_pem'].assert_called_once_with({}, opener=self.request)
        self.api['decrypt'].assert_not_called()
        self.assertNotIn('sensitive fixture', str(caught.exception) + repr(self.log))
        self.assertCountEqual([p.name for p in self.cache.iterdir()], self.names)

    def test_reject_truncated_trailing_or_oversize_deflate(self):
        good = self.blobs[-1]
        for data in (good[:-1], good + b'!', zlib.compress(b'x' * 100)[2:-4]):
            self.blobs[-1] = data
            self.repin()
            with self.subTest(data=data), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    apple.prepare(Path(tmp), self.log.append)
                self.assertFalse((Path(tmp) / 'ROOT.img').exists())

    def test_helper_error_sanitized_then_retry_from_cache(self):
        self.api['metadata'].side_effect = ValueError('sensitive fixture')
        with self.assertRaises(ValueError) as caught:
            self.run_prepare()
        self.assertNotIn('sensitive fixture', repr(self.log) + str(caught.exception))
        self.assertFalse(self.output.exists())
        self.calls.clear()
        self.api['metadata'].side_effect = None
        self.assertEqual(self.run_prepare().read_bytes(), self.expected)
        self.assertEqual(self.calls, [])

    def test_wrong_helper_result_or_final_bytes(self):
        self.api['decrypt'].side_effect = None
        for outcome in ((27, sha(self.clear[0])), (28, '0' * 64)):
            self.api['decrypt'].return_value = outcome
            with self.assertRaises(ValueError):
                self.run_prepare()
            self.assertEqual(self.api['decrypt'].call_count, 1)
            self.api['decrypt'].reset_mock()
            self.assertFalse(self.output.exists())
        self.api['decrypt'].side_effect = [(len(c), sha(c)) for c in self.clear[:2]]
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertEqual(self.api['decrypt'].call_count, 2)
        self.assertFalse(self.output.exists())

    def test_no_symlinks_hardlinks_or_untrusted_cache(self):
        target = self.work / 'untouched'
        target.write_bytes(b'retain')
        target.chmod(0o600)
        self.cache.symlink_to(self.work)
        with self.assertRaises((OSError, ValueError)):
            self.run_prepare()
        self.cache.unlink()
        self.cache.mkdir()
        self.cache.chmod(0o777)
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.cache.chmod(0o700)
        slot = self.cache / self.names[0]
        for create in (lambda: slot.symlink_to(target), lambda: os.link(target, slot)):
            create()
            with self.assertRaises((OSError, ValueError)):
                self.run_prepare()
            slot.unlink()
        self.assertFalse(self.calls)
        self.assertEqual(target.read_bytes(), b'retain')


if __name__ == '__main__':
    unittest.main()
