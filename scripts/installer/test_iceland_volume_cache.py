# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic inputs, real sparse files and exclusive publication."""
from contextlib import nullcontext
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import iceland_apple as apple
import iceland_local as local
import iceland_volume_cache as cache
import test_iceland_apple as synthetic

prep = cache.prep


class _Output(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.base / 'result'
        self.images = self.base / 'images'
        self.images.mkdir()
        self.keep = self.base / 'ROOT.img'
        self.keep.write_bytes(b'user-provided')
        self.download = self.base / '.apple-26C5035r'
        self.download.mkdir()
        (self.download / 'partial').write_bytes(b'retain')
        self.spec = ('OS', 'sample', 6, 'fixture')
        self.sample = self.images / self.spec[1]
        self.sample.write_bytes(b'sample')
        self.root = None
        self.enterContext(patch.object(prep.mount, 'filler', return_value=self.fill))
        self.enterContext(patch.object(prep.volume, 'build', side_effect=self.build))
        self.enterContext(patch.object(prep.volume, 'inspect', return_value={'profile': 'fixture'}))
        self.enterContext(patch.object(prep.volume, 'reference', side_effect=lambda _: nullcontext(self)))
        self.enterContext(patch.object(prep.update, 'rehearse',
                                       return_value={'status': 'unchanged', 'installed_xid': 3}))
        self.free = self.enterContext(patch.object(cache, '_free', return_value=47 << 30))
        self.loops = self.enterContext(patch.object(local, 'free_loops', return_value=[('a',1), ('b',2), ('c',3)]))
        self.mk = self.enterContext(patch.object(prep.volume, 'check_tool'))
        self.sources = self.enterContext(patch.object(prep.volume, 'sources'))

    def fill(self, root, disk):
        self.assertEqual(root, self.root)
        self.assertTrue(root.exists())
        with disk.open('xb') as f:
            f.truncate(prep.volume.DISK)
            f.write(b'synthetic')

    def build(self, root, disk, ref, mkapfs, *, fill):
        fill(root, disk)
        return {'profile': 'fixture', 'populated': True}

    def empty_seed(self, path, size):
        self.assertFalse(self.root.exists())
        path.write_bytes(prep.SEED)

    def assert_intact(self):
        self.assertEqual(self.keep.read_bytes(), b'user-provided')
        self.assertEqual(self.sample.read_bytes(), b'sample')
        self.assertEqual((self.download / 'partial').read_bytes(), b'retain')
        self.assertFalse([p for p in self.base.iterdir() if p.name.startswith('.ice-')])


class Cache(_Output):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(cache.clean, 'WINDOWS', (self.spec,)))
        self.created = self.enterContext(patch.object(cache.clean, 'make_root', side_effect=self.source))

    def source(self, images, root):
        self.assertEqual(images, self.images)
        self.assertFalse(root.exists())
        self.assertNotEqual(root.parent, self.base)
        self.root = root
        with root.open('xb') as f:
            f.truncate(cache.ROOT_BYTES)

    def prepare(self, progress=None):
        return cache.prepare(self.images, self.out, self.base, None, None, progress=progress)

    def test_budget_and_early_release(self):
        # The measured inputs exceed the real 64 GiB staging window if all
        # four files coexist. Require two separate allocation phases.
        m = 1 << 20
        downloads = sum(item[2] for item in apple.RANGES)
        disk, packed = 21810 * m, 21590 * m
        self.assertGreater(downloads + cache.ROOT_BYTES + disk + packed, local.CACHE_BYTES)
        peak = downloads + max(cache.ROOT_BYTES + disk, disk + packed)
        self.assertLess(peak + cache.MARGIN, local.CACHE_BYTES)
        events = []
        report = self.prepare(events.append)
        self.assertLess(events.index('volumes-complete'), events.index('source-released'))
        self.assertLess(events.index('source-released'), events.index('store-payload'))
        self.assertEqual(report, prep.check(self.out, self.base))
        self.assertFalse(report['device_install_allowed'])
        self.assert_intact()

    def test_insufficient_space_before_and_during(self):
        for available in ([1], [47 << 30, 1], [47 << 30, 30 << 30, 1]):
            self.free.side_effect = available
            with self.subTest(available=available), self.assertRaisesRegex(ValueError, 'space'):
                self.prepare()
            if len(available) == 1:
                self.created.assert_not_called()
            self.assertFalse(self.out.exists())
            self.assert_intact()

    def test_source_and_output_protection(self):
        self.sample.unlink()
        self.sample.symlink_to(self.keep)
        with self.assertRaises(ValueError):
            self.prepare()
        self.sample.unlink()
        os.mkfifo(self.sample)
        with self.assertRaises(ValueError):
            self.prepare()
        self.sample.unlink()
        self.sample.write_bytes(b'sample')
        os.link(self.sample, self.images / 'duplicate')
        with self.assertRaises(ValueError):
            self.prepare()
        (self.images / 'duplicate').unlink()
        self.out.symlink_to(self.keep)
        with self.assertRaises(ValueError):
            self.prepare()
        self.created.assert_not_called()
        self.assert_intact()

    def test_sparse_probe_fails_closed(self):
        with patch.object(cache.os, 'lseek', return_value=0), self.assertRaises(ValueError):
            self.prepare()
        self.created.assert_not_called()
        self.assert_intact()

    def test_damaged_input_releases_only_temporary_source(self):
        def fail(images, root):
            self.source(images, root)
            raise ValueError('damaged source')
        self.created.side_effect = fail
        with self.assertRaisesRegex(ValueError, 'damaged source'):
            self.prepare()
        self.assertFalse(self.root.exists())
        self.assertFalse(self.out.exists())
        self.assert_intact()

    def test_no_publication_after_interrupt_and_retry(self):
        for stop in ('source-ready', 'assemble', 'volumes-complete', 'source-released',
                     'store-committed', 'publish'):
            def notify(step):
                if step == stop:
                    raise InterruptedError
            with self.subTest(stop=stop), self.assertRaises(InterruptedError):
                self.prepare(notify)
            self.assertFalse(self.out.exists())
            self.assert_intact()
        self.assertEqual(self.prepare()['checkpoint'], 3)


class AppleSource(_Output):
    """Real range handling, assembly and verification with a local synthetic CDN."""
    def setUp(self):
        super().setUp()
        self.original_ranges = apple.RANGES
        self.cdn = synthetic.AssemblyTests()
        self.addCleanup(self.cdn.doCleanups)
        self.cdn.setUp()
        self.enterContext(patch.object(cache, 'ROOT_BYTES', len(self.cdn.expected)))
        self.saved = self.base / cache.DOWNLOADS

    def fill(self, root, disk):
        self.root = root
        self.assertEqual(root.read_bytes(), self.cdn.expected)
        self.assertNotIn(root.parent, (self.base, self.saved))
        super().fill(root, disk)

    def run_online(self, allow=True, notify=None):
        return cache.prepare_from_apple(self.out, self.base, None, None,
                                        allow_network=allow, progress=notify)

    def test_network_permission_is_explicit(self):
        for allow in (False, 1, 'yes', None):
            with self.subTest(allow=allow), self.assertRaises(ValueError):
                self.run_online(allow)
        apple._context.assert_not_called()
        self.assertFalse(self.saved.exists())
        self.assert_intact()

    def test_original_download_size_before_network(self):
        with patch.object(apple, 'RANGES', self.original_ranges):
            self.free.return_value = 53 << 30
            with self.assertRaisesRegex(ValueError, 'space'):
                self.run_online()
            apple._context.assert_not_called()
            self.assertLess(cache._budget() + cache.MARGIN + sum(r[2] for r in apple.RANGES),
                            local.CACHE_BYTES)
        self.assert_intact()

    def test_no_request_with_missing_tools_or_duplicate_loop(self):
        for mock in (self.mk, self.sources):
            mock.side_effect = ValueError('wrong tool')
            with self.assertRaisesRegex(ValueError, 'wrong tool'):
                self.run_online()
            mock.side_effect = None
        self.loops.return_value = [('a', 1), ('b', 2), ('alias', 1)]
        with self.assertRaisesRegex(ValueError, 'loop'):
            self.run_online()
        apple._context.assert_not_called()

    def abandon(self):
        # No cleanup handlers. Simulate death after a large allocation.
        code = """import os, sys
from pathlib import Path
import iceland_volume_cache as c
os.umask(0o077)
with c._workspace(Path(sys.argv[1])) as job:
    tmp = job / '.ice-work-abcd1234' / 'result'
    tmp.mkdir(parents=True)
    with (tmp/'disk').open('xb') as f:
        f.truncate(c.prep.store.DISK_BYTES)
    os._exit(27)
"""
        child = subprocess.run([sys.executable, '-B', '-c', code, self.out],
                               cwd=Path(cache.__file__).parent, timeout=15)
        self.assertEqual(child.returncode, 27)
        return self.base / cache.JOB

    def test_unclean_exit_and_retry_reclaims_only_the_known_work(self):
        job = self.abandon()
        other = self.base / '.ice-work-unrelated'
        other.mkdir()
        self.assertTrue(job.exists())
        self.assertFalse(self.run_online()['device_install_allowed'])
        self.assertFalse(job.exists())
        self.assertTrue(other.exists())
        self.assertTrue(self.out.is_dir())

    def test_recovery_refuses_alias_foreign_file_and_wrong_destination(self):
        job = self.abandon()
        for kind in ('name', 'symlink', 'link'):
            foreign = job / ('notes' if kind == 'name' else '.ice-work-abcd1234/result/seed')
            if kind == 'symlink':
                foreign.symlink_to(self.keep)
            elif kind == 'link':
                os.link(self.keep, foreign)
            else:
                foreign.write_bytes(b'private')
            with self.assertRaises(ValueError):
                self.run_online()
            self.assertTrue(foreign.exists())
            self.assertTrue((job / '.ice-work-abcd1234/result/disk').exists())
            foreign.unlink()
        self.out = self.base / 'other'
        with self.assertRaises(ValueError):
            self.run_online()
        self.assertTrue(job.exists())
        self.assertEqual(self.keep.read_bytes(), b'user-provided')
        apple._context.assert_not_called()

    def test_recover_empty_directory_but_not_unknown_contents(self):
        job = self.base / cache.JOB
        job.mkdir(mode=0o700)
        unknown = job / 'disk'
        unknown.write_bytes(b'keep')
        with self.assertRaises(ValueError):
            self.run_online()
        self.assertEqual(unknown.read_bytes(), b'keep')
        unknown.unlink()
        self.assertFalse(self.run_online()['device_install_allowed'])
        self.assert_intact()

    def test_renamed_downloads_cannot_evade_parent_lock(self):
        with cache._locked_cache(self.base) as directory:
            directory.rename(self.base / 'aside')
            with self.assertRaises(BlockingIOError):
                self.run_online()
        apple._context.assert_not_called()

    def test_only_expected_link_pairs_and_single_jobs(self):
        job = self.abandon()
        result = job / '.ice-work-abcd1234/result'
        os.link(result/'disk', result/'seed')
        with self.assertRaises(ValueError):
            self.run_online()
        (result/'seed').unlink()
        extra = job / '.ice-work-defg1234'
        extra.mkdir()
        with self.assertRaises(ValueError):
            self.run_online()
        extra.rmdir()
        tmp = result / '.volumes-abcd1234'
        tmp.mkdir()
        os.link(result/'disk', tmp/'disk')
        self.assertFalse(self.run_online()['device_install_allowed'])
        self.assert_intact()

    def test_result_cannot_be_nested_inside_staging(self):
        for name in (cache.DOWNLOADS, cache.JOB):
            tmp = self.base / name
            tmp.mkdir(mode=0o700)
            self.out = tmp / 'nested'
            with self.assertRaises(ValueError):
                self.run_online()
            with self.assertRaises(ValueError):
                cache.prepare(self.images, self.out, self.base, None, None)
            self.assertEqual(list(tmp.iterdir()), [])
        apple._context.assert_not_called()

    def test_partial_download_then_reuse_after_pack_failure(self):
        def interrupt(res):
            if self.cdn.calls[-1][0] == 208:
                raise OSError('synthetic interruption')
            return res
        self.cdn.reply = interrupt
        with self.assertRaises(ValueError):
            self.run_online()
        self.assertEqual((self.saved / self.cdn.names[1]).read_bytes(), self.cdn.blobs[1][:8])
        self.assertFalse(self.out.exists())
        self.cdn.calls.clear()
        self.cdn.reply = lambda response: response

        def stop(step):
            if step == 'store-payload':
                raise InterruptedError
        with self.assertRaises(InterruptedError):
            self.run_online(notify=stop)
        self.assertEqual(self.cdn.calls[0], (208, 215))
        self.assertFalse(self.root.exists())
        self.assertFalse(self.out.exists())
        self.assert_intact()
        self.cdn.calls.clear()
        self.cdn.api['fcs_key_pem'].reset_mock()
        result = self.run_online()
        self.assertEqual(result, prep.check(self.out, self.base))
        self.assertFalse(result['device_install_allowed'])
        self.assertFalse(self.cdn.calls)
        self.assertEqual(self.cdn.api['fcs_key_pem'].call_count, 2)
        self.assertCountEqual([p.name for p in self.saved.iterdir()], self.cdn.names)
        self.assert_intact()

    def test_bad_digest_and_insufficient_space_after_download(self):
        last = self.cdn.blobs[-1]
        self.cdn.blobs[-1] = bytes(len(last))
        with self.assertRaises(ValueError):
            self.run_online()
        self.cdn.api['decrypt'].assert_not_called()
        self.cdn.blobs[-1] = last
        self.cdn.calls.clear()
        self.free.side_effect = [47 << 30, 1]
        with self.assertRaisesRegex(ValueError, 'space'):
            self.run_online()
        self.cdn.api['decrypt'].assert_not_called()
        self.assertEqual(self.cdn.calls[0][0], 400)
        self.assertFalse(self.out.exists())
        self.assert_intact()

    def test_cache_lock_links_and_unrelated_files(self):
        self.saved.symlink_to(self.download)
        with self.assertRaises((ValueError, OSError)):
            self.run_online()
        self.saved.unlink()
        self.saved.mkdir(mode=0o700)
        fd = os.open(self.saved, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_online()
        finally:
            os.close(fd)
        for name in ['ROOT.img', self.cdn.names[-1]]:
            entry = self.saved / name
            os.link(self.keep, entry)
            with self.assertRaises(ValueError):
                self.run_online()
            entry.unlink()
        apple._context.assert_not_called()
        self.assert_intact()


if __name__ == '__main__':
    unittest.main()
