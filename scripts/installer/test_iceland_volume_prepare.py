# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline transaction tests. Tiny fake volumes, real sparse output and seed checks."""
from contextlib import nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import iceland_volume_prepare as prep


class Preparation(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.directory / 'run'
        self.root = self.directory / 'source'
        self.root.write_bytes(b'static')
        self.enterContext(patch.object(prep.mount, 'filler', return_value=self.fill))
        self.enterContext(patch.object(prep.volume, 'build', side_effect=self.build))
        self.enterContext(patch.object(prep.volume, 'inspect', return_value={'profile': 'fixture'}))
        self.enterContext(patch.object(prep.volume, 'reference', side_effect=lambda _: nullcontext(self)))
        self.update = self.enterContext(patch.object(prep.update, 'rehearse',
                                         return_value={'status': 'unchanged', 'installed_xid': 4}))

    def empty_seed(self, path, size):
        self.assertEqual(size, 299 << 30)
        path.write_bytes(prep.SEED)

    def fill(self, root, dest):
        self.assertEqual(root, self.root)
        with dest.open('xb') as f:
            f.truncate(prep.volume.DISK)
            f.write(b'volume')

    def build(self, root, dest, ref, mkapfs, *, fill):
        fill(root, dest)
        return {'profile': 'fixture', 'populated': True}

    def run_builder(self, progress=None):
        return prep.prepare(self.root, self.out, self.directory, None, None, progress=progress)

    def test_publish_readback_and_no_overwrite(self):
        result = self.run_builder()
        self.assertEqual(result, prep.check(self.out, self.directory))
        self.assertEqual(result['storage']['present'], 1)
        for key in ('boot_verified', 'device_install_allowed', 'device_tested'):
            self.assertIs(result[key], False)
        with self.assertRaises(ValueError):
            self.run_builder()
        self.assertEqual(self.root.read_bytes(), b'static')
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)
        (self.out / 'seed').write_bytes(bytes(32))
        with self.assertRaises(ValueError):
            prep.check(self.out, self.directory)

    def test_preexisting_directory_and_race(self):
        def collide(step):
            if step == 'publish':
                self.out.mkdir()
                self.winner = self.out.stat()
        with self.assertRaises(FileExistsError):
            self.run_builder(collide)
        self.assertEqual(self.out.stat().st_ino, self.winner.st_ino)
        self.assertFalse(list(self.out.iterdir()))
        with self.assertRaises(ValueError):
            self.run_builder()

    def test_abort_and_retry(self):
        for stop in ('assemble', 'volumes-complete', 'store-payload', 'store-bitmap', 'store-verified',
                     'store-committed', 'store-readback', 'publish'):
            def abort(step):
                self.assertFalse(self.out.exists())
                if step == stop:
                    raise InterruptedError
            with self.subTest(stop=stop), self.assertRaises(InterruptedError):
                self.run_builder(abort)
            self.assertEqual(list(self.directory.iterdir()), [self.root])
        self.assertEqual(self.run_builder()['checkpoint'], 4)

    def test_wrong_checkpoint_no_publish(self):
        self.update.return_value = {'status': 'replaced'}
        with self.assertRaises(ValueError):
            self.run_builder()
        self.assertFalse(self.out.exists())

    def test_forged_receipt_never_enables_writes(self):
        self.run_builder()
        receipt = self.out / 'report.json'
        receipt.write_bytes(receipt.read_bytes().replace(b'false', b'true'))
        with self.assertRaises(ValueError):
            prep.check(self.out, self.directory)

    def test_private_work_area_only(self):
        (self.directory / '.git').mkdir()
        with self.assertRaises(ValueError):
            self.run_builder()
        self.assertFalse(self.out.exists())
        (self.directory / '.git').rmdir()
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            self.run_builder()
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
