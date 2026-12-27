# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic phase and file-boundary tests, without any APFS releases."""
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import iceland_store as store
import iceland_volume_update as vu

PAGE = store.PAGE
BASE = store.PAYLOAD_OFFSET // PAGE + (1025 << 20) // PAGE
OLD = {0: (1, 'system'), 1: (64, 'data'), 2: (16, 'preboot'), 3: (8, 'vm'), 4: (192, 'update')}
NEW = {**OLD, 0: (1, 'candidate'), 2: (16, 'candidate preboot')}


class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / 'store'
        with self.path.open('xb') as f:
            f.truncate(store.STORE_BYTES)
            f.write(store.store_header(store.PAGES, 3))
            f.seek((BASE + 40) * PAGE)
            f.write(b'keep')
            self.mapblock = 1 + vu.FIRST // (8 * PAGE)
            bitmap = bytearray(PAGE)
            for n in (0, 9, 40):
                at = (vu.FIRST + n) % (8 * PAGE)
                bitmap[at // 8] |= 1 << (at % 8)
            f.seek(self.mapblock * PAGE)
            f.write(bitmap)
            for n in (50, 51):
                at = (vu.FIRST + n) % (8 * PAGE)
                bitmap[at // 8] |= 1 << (at % 8)
        self.original = self.path.stat()
        self.fd = self.enterContext(self.path.open('rb')).fileno()
        self.slots = NEW.copy()
        self.writes = {'pages': [(BASE + 50, b'x' * (2*PAGE))], 'bitmap': [(self.mapblock, bytes(bitmap))],
                       'commit': [(BASE + 9, b'c' * PAGE)], 'copy': [(BASE, b'c' * PAGE)]}
        self.update = SimpleNamespace(STEPS=vu.STEPS, blocks=self.writes.__getitem__,
                                      check=([self.mapblock], hashlib.sha256(bitmap).hexdigest()))

    def simulate(self, progress=None):
        def observe(read):
            changed = read([BASE + 9])[BASE + 9] == b'c' * PAGE
            return (self.slots, 8) if changed else (OLD, 7)
        with tempfile.TemporaryFile() as temp:
            overlay = vu._Overlay(self.fd, temp.fileno())
            vu._apply(overlay, self.update, observe, (OLD, 7), (NEW, 8),
                      [(BASE + 40, 100)], [(BASE + 40, 2)], {BASE + 9}, BASE + 9, progress)
            self.assertEqual(overlay.read([BASE + 40])[BASE + 40][:4], b'keep')
        self.assertEqual(store._stamp(self.original), store._stamp(self.path.stat()))

    def test_interruption_leaves_source_unchanged_and_can_restart(self):
        for phase in vu.STEPS:
            def stop(step):
                if step == phase:
                    raise InterruptedError
            with self.assertRaises(InterruptedError):
                self.simulate(stop)
            self.assertEqual(store._stamp(self.original), store._stamp(self.path.stat()))
        stages = []
        self.simulate(stages.append)
        self.assertEqual(stages, list(vu.STEPS))

    def test_reject_overlap_even_if_reported_free_and_reserved_tail(self):
        for invalid in (BASE + 39, BASE + 40, BASE + 41, BASE + 139, BASE - 1, 0,
                        store.STORE_BYTES // PAGE - 1):
            self.writes['pages'] = [(invalid, b'x' * (2*PAGE))]
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.simulate()

    def test_reject_wrong_bitmap_commit_and_non_system_changes(self):
        for step, block in (('bitmap', 0), ('commit', BASE + 8), ('copy', BASE + 1)):
            with patch.dict(self.writes, {step: [(block, b'c' * PAGE)]}), self.assertRaises(ValueError):
                self.simulate()
        for slot in (1, 3, 4):
            with patch.dict(self.slots, {slot: (OLD[slot][0], 'changed')}), self.assertRaises(ValueError):
                self.simulate()
        self.update.check = ([10], '0' * 64)
        with self.assertRaises(ValueError):
            self.simulate()

    def test_consistent_checksum_cannot_clear_a_kept_page(self):
        self.writes['bitmap'] = [(self.mapblock, store.ZERO)]
        self.update.check = ([self.mapblock], hashlib.sha256(store.ZERO).hexdigest())
        with self.assertRaises(ValueError):
            self.simulate()

    def test_header_counts_initial_pages_not_current_population(self):
        bitmap = bytearray(store.BITMAP_BYTES)
        for n in (0, 256, vu.FIRST, vu.FIRST + 1, store.PAGES - 5, store.PAGES - 1):
            bitmap[n // 8] |= 1 << (n % 8)
        header = store.store_header(store.PAGES, 5)
        self.assertEqual(vu._installed_count(header, bitmap), 6)
        for count in (0, 4, 7):
            with self.assertRaises(ValueError):
                vu._installed_count(store.store_header(store.PAGES, count), bitmap)
        for n in (0, 1, 255, 256, vu.FIRST, store.PAGES - 256, store.PAGES - 5, store.PAGES - 1):
            bitmap[n // 8] ^= 1 << (n % 8)
            with self.subTest(page=n), self.assertRaises(ValueError):
                vu._installed_count(header, bitmap)
            bitmap[n // 8] ^= 1 << (n % 8)

    @unittest.skipUnless(os.environ.get('ICE_VOLUME_REFERENCE'), 'optional local fixed reference')
    def test_pinned_store_update_with_synthetic_pages(self):
        root = Path(os.environ['ICE_VOLUME_REFERENCE'])
        with vu.volume.reference(root) as sd:
            def read(blocks):
                return {b: os.pread(self.fd, PAGE, b * PAGE) for b in blocks}
            old = sd.Store(read, store.PAGES)
            self.update = sd.StoreUpdate(old, vu.FIRST, {50: b'x' * PAGE, 51: b'y' * PAGE}, [],
                                         {9: b'c' * PAGE, 0: b'c' * PAGE})
            self.simulate()
        if os.environ.get('ICE_VOLUME_DISK'):
            result = vu.inspect(root, Path(os.environ['ICE_VOLUME_DISK']))
            self.assertEqual(result['volumes'][1], (64, vu.volume.DATA))
            self.assertEqual(result['volumes'][3], (8, vu.volume.IDS['VM']))

    def test_reject_missing_or_wrong_source_before_loading_reference(self):
        src = self.root / 'disk'
        with src.open('xb') as f:
            f.truncate(store.DISK_BYTES)
            f.write(b'example')
        for bad in ('', None, '0' * 64):
            with self.assertRaises(ValueError):
                vu.rehearse(self.root, self.path, src, source_identity=bad)
        link = self.root / 'alias'
        link.symlink_to(src)
        with self.assertRaises(ValueError):
            vu.rehearse(self.root, self.path, link, source_identity='a' * 64)
        self.assertEqual(store._stamp(self.original), store._stamp(self.path.stat()))


if __name__ == '__main__':
    unittest.main()
