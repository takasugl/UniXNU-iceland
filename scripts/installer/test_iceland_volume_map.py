# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Tiny synthetic pages only. No trusted root or boot authorization."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

import iceland_volume_map as maps


class VolumeMapTests(unittest.TestCase):
    def test_stale_bytes_hidden_and_page_bounds_checked(self):
        bitmap = bytearray(maps.store.BITMAP_BYTES)
        with tempfile.TemporaryFile() as f:
            f.seek(maps.store.PAYLOAD_OFFSET + maps.FIRST * maps.PAGE)
            f.write(b'x' * maps.PAGE * 3)
            f.flush()
            bitmap[maps.FIRST // 8] = 5
            self.assertEqual(maps._logical(f.fileno(), bitmap, 0, 3),
                             b'x' * maps.PAGE + bytes(maps.PAGE) + b'x' * maps.PAGE)
            for first, length in ((-1, 1), (0, 1025), (maps.COUNT - 1, 2)):
                with self.assertRaises(ValueError):
                    maps._logical(f.fileno(), bitmap, first, length)

    def test_bad_pin_rejected_before_opening_store(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'map'
            path.write_bytes(maps.HEADER + bytes(512))
            with self.assertRaisesRegex(ValueError, 'digest'):
                maps.verify_store(folder, path, '0' * 96, Path(folder) / 'absent')

    def test_compact_only_adjacent(self):
        self.assertEqual(maps.compact([(8, 1), (3, 2), (5, 3)]), [(3, 6)])
        for runs in ([], [(0, 1)], [(3, 0)], [(5, 2), (6, 1)], [(maps.COUNT - 1, 2)]):
            with self.subTest(runs=runs), self.assertRaises(ValueError):
                maps.compact(runs)

    def test_volume_extent_isolation(self):
        slots = {0: [(3, 4)], 1: [(8, 2)], 2: [(11, 2)], 3: [(16, 1)]}
        maps.disjoint(slots, [(20, 3)])
        for other in ((4, 1), (10, 2), (12, 2), (3, 20)):
            with self.assertRaises(ValueError):
                maps.disjoint(slots, [other])
            with self.assertRaises(ValueError):
                maps.disjoint(slots | {1: [other]}, [])

    def test_encoding_binds_ranges_and_contents(self):
        def read(first, count):
            return bytes([first]) * (count * 4096)
        ranges = [(5, 2), (9, 1)]
        raw = maps.entry(0, 5, ranges, read)
        self.assertEqual(len(raw), 104 + 32)
        self.assertEqual(struct.unpack_from('<II', raw), (0, 1))
        self.assertEqual(struct.unpack_from('<QQ', raw, 40), (5, 2))
        self.assertEqual(raw[56:104], hashlib.sha384(
            maps.HEADER + raw[:56] + raw[104:] + read(5, 2) + read(9, 1)).digest())
        self.assertNotEqual(maps.entry(2, 5, ranges, read)[56:104], raw[56:104])
        self.assertNotEqual(maps.entry(0, 6, ranges, read)[56:104], raw[56:104])
        self.assertNotEqual(maps.entry(0, 5, [(5, 3)], read)[56:104], raw[56:104])
        with self.assertRaises(ValueError):
            maps.entry(0, 7, ranges, read)
        with self.assertRaises(ValueError):
            maps.entry(0, 5, ranges, lambda *_: b'')
        with self.assertRaises(ValueError):
            maps.entry(1, 5, ranges, read)


if __name__ == '__main__':
    unittest.main()
