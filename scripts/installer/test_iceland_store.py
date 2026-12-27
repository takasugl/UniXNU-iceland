# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Small synthetic extents in full-geometry sparse files. No device or OS data."""
import errno
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

import iceland_store as store

PAGE = 4096
PAGES = 78381056
DISK = 299 << 30
SIZE = 300 << 30
OFFSET = 2393 * PAGE
ZERO = bytes(PAGE)


def put(path, pos, data):
    with path.open('r+b') as f:
        f.seek(pos)
        f.write(data)


def get(path, pos, size=PAGE):
    with path.open('rb') as f:
        f.seek(pos)
        return f.read(size)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.disk, self.out = self.root / 'disk', self.root / 'store'
        self.pages = {0: b'X' + ZERO[1:], 7: b'7' * PAGE, 8: b'8' * PAGE,
                      32768: b'B' * PAGE, PAGES - 1: ZERO[1:] + b'Y'}
        with self.disk.open('xb') as f:
            f.truncate(DISK)
            for number, data in self.pages.items():
                f.seek(number * PAGE)
                f.write(data)
            f.seek(8192 * PAGE)
            f.write(bytes(4 << 20))  # allocated zeros must not acquire bits

    def test_reference_format_and_sparse_readback(self):
        info = store.build(self.disk, self.out)
        self.assertEqual(info, store.verify(self.disk, self.out, expected=info))
        self.assertEqual(info['pages'], PAGES)
        self.assertEqual(info['present'], 5)
        self.assertEqual(info['payload_offset'], OFFSET)
        self.assertEqual(info['tail_bytes'], SIZE - DISK - OFFSET)
        self.assertGreaterEqual(info['tail_bytes'], 712 << 20)
        attr = self.out.stat()
        self.assertEqual(attr.st_size, SIZE)
        self.assertLess(attr.st_blocks * 512, 64 << 20)
        self.assertFalse(attr.st_mode & 0o077)
        header = get(self.out, 0)
        self.assertEqual(header, store.store_header(PAGES, 5))
        # yzddmr6 system_disk.store_header(78381056, 5), v0.16.0.
        self.assertEqual(hashlib.sha256(header).hexdigest(),
                         'bc369ac454342ddf07b77b6fb830fb0a6b5989623915dd01c6095800d69654ad')
        self.assertEqual(struct.unpack_from('<8sIIQ', header, 64), (b'SHNGEXT1', 5, 0, 5))
        self.assertEqual(struct.unpack_from('<I', header, 60)[0], zlib.crc32(header[:60]))
        self.assertEqual(struct.unpack_from('<I', header, 124)[0], zlib.crc32(header[:60] + header[64:124]))
        self.assertEqual(info['seed_identity'], header[24:56].hex())
        bitmap = bytearray(OFFSET - PAGE)
        bitmap[:2], bitmap[4096], bitmap[-1] = b'\x81\x01', 1, 128
        self.assertTrue(bitmap == get(self.out, PAGE, len(bitmap)))
        self.assertEqual(info['metadata_sha256'], hashlib.sha256(header + bitmap).hexdigest())
        digest = hashlib.sha256(b'SHNGSEED2' + struct.pack('<Q', DISK))
        for page, data in self.pages.items():
            digest.update(struct.pack('<Q', page) + data)
            self.assertEqual(store.read_page(self.out, page), data)
            self.assertEqual(get(self.out, OFFSET + page * PAGE), data)
        self.assertEqual(digest.hexdigest(), info['disk_identity'])
        for page in (1, 6, 8192, 32767, PAGES - 2):
            self.assertEqual(store.read_page(self.out, page), ZERO)
        for page in (-1, PAGES, True):
            with self.assertRaises(ValueError):
                store.read_page(self.out, page)
        for page in (-1, PAGES - 1, True):
            with self.assertRaises(ValueError):
                store.store_header(page, 1)
        with self.assertRaises(ValueError):
            store.store_header(PAGES, PAGES + 1)

    def test_corruption_including_holes_and_tail(self):
        info = store.build(self.disk, self.out)
        for offset in (0, 60, 72, 124, 4095, PAGE, OFFSET - 1, OFFSET, OFFSET + PAGE,
                       OFFSET + DISK - 1, OFFSET + DISK, SIZE - (712 << 20), SIZE - 1):
            original = get(self.out, offset, 1)
            put(self.out, offset, bytes([original[0] ^ 1]))
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                store.verify(self.disk, self.out)
            if offset == OFFSET + PAGE:
                self.assertEqual(store.read_page(self.out, 1), ZERO)
            put(self.out, offset, original)
        put(self.disk, 0, b'A')
        with self.assertRaises(ValueError):
            store.verify(self.disk, self.out)
        put(self.out, OFFSET, b'A')
        with self.assertRaises(ValueError):
            store.verify(self.disk, self.out, expected=info)

    def test_interrupt_before_and_after_header_can_retry(self):
        for phase in ('payload', 'bitmap', 'verified', 'committed'):
            def interrupt(step):
                self.assertFalse(self.out.exists())
                if step == phase:
                    tmp, = [p for p in self.root.iterdir() if p != self.disk]
                    expected = store.store_header(PAGES, 5) if phase == 'committed' else ZERO
                    self.assertEqual(get(tmp, 0), expected)
                    raise InterruptedError
            with self.subTest(phase=phase), self.assertRaises(InterruptedError):
                store.build(self.disk, self.out, progress=interrupt)
            self.assertEqual(list(self.root.iterdir()), [self.disk])
        self.assertEqual(store.build(self.disk, self.out), store.verify(self.disk, self.out))

    def test_corrupt_staging_or_changed_input_prevents_publication(self):
        for offset in (PAGE, OFFSET, SIZE - 1):
            def tamper(step):
                if step == 'bitmap':
                    tmp, = [p for p in self.root.iterdir() if p != self.disk]
                    put(tmp, offset, b'z')
            with self.assertRaises(ValueError):
                store.build(self.disk, self.out, progress=tamper)
            self.assertFalse(self.out.exists())

        def change(step):
            if step == 'verified':
                put(self.disk, PAGE, b'change')
        with self.assertRaises(ValueError):
            store.build(self.disk, self.out, progress=change)
        self.assertFalse(self.out.exists())

    def test_exclusive_publish_even_if_destination_appears_late(self):
        def race(step):
            if step == 'committed':
                self.out.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            store.build(self.disk, self.out, progress=race)
        with self.assertRaises(FileExistsError):
            store.build(self.disk, self.out)
        self.assertEqual(self.out.read_bytes(), b'keep')
        self.assertEqual(set(self.root.iterdir()), {self.disk, self.out})

    def test_bad_paths_and_geometry(self):
        short = self.root / 'short'
        short.write_bytes(b'disk')
        link = self.root / 'alias'
        link.symlink_to(self.disk)
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        for source in (link, short, fifo, self.root):
            with self.assertRaises(ValueError):
                store.build(source, self.out)
            self.assertFalse(self.out.exists())
        for dest in (self.disk, link, fifo):
            with self.assertRaises(FileExistsError):
                store.build(self.disk, dest)
        with self.assertRaises(ValueError):
            store.verify(self.disk, short)
        self.assertEqual(short.read_bytes(), b'disk')
        (self.root / '.git').mkdir()
        with self.assertRaises(ValueError):
            store.build(self.disk, self.out)
        self.assertFalse(self.out.exists())

    def test_read_error_never_counts_as_a_hole(self):
        with patch.object(store.os, 'lseek', side_effect=OSError(errno.EIO, 'I/O error')):
            with self.assertRaises(OSError):
                store.build(self.disk, self.out)
        self.assertEqual(list(self.root.iterdir()), [self.disk])

    def test_short_write_or_failed_sync_never_publishes(self):
        for fn, failure, error in [('pwrite', dict(return_value=1), ValueError),
                                   ('fsync', dict(side_effect=[None, OSError(errno.EIO, 'sync')]), OSError)]:
            with patch.object(store.os, fn, **failure), self.assertRaises(error):
                store.build(self.disk, self.out)
            self.assertEqual(list(self.root.iterdir()), [self.disk])

    def test_hard_links_and_stale_temporary_file(self):
        old = self.root / '.iceland-store-old'
        old.write_bytes(b'previous interruption')
        alias = self.root / 'extra'
        os.link(self.disk, alias)
        with self.assertRaises(ValueError):
            store.build(self.disk, self.out)
        alias.unlink()
        info = store.build(self.disk, self.out)
        self.assertEqual(old.read_bytes(), b'previous interruption')
        self.assertEqual(info, store.verify(self.disk, self.out))

    def test_corruption_after_readback_prevents_publication(self):
        for phase in ('verified', 'committed'):
            def tamper(step):
                if step == phase:
                    tmp, = [p for p in self.root.iterdir() if p != self.disk]
                    put(tmp, OFFSET, b'z')
            with self.assertRaises(ValueError):
                store.build(self.disk, self.out, progress=tamper)
            self.assertEqual(list(self.root.iterdir()), [self.disk])


if __name__ == '__main__':
    unittest.main()
