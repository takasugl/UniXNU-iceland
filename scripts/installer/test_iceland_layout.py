# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Fixed OPD2513 profile tests with synthetic files and no device access."""
import hashlib
import struct
import sys
import unittest
from unittest.mock import patch
import zlib

import iceland_layout as layout
from iceland_layout import BLOCK, GIB, GPT, packed, preview

sys.path.insert(0, str(layout.CORE / 'scripts/dual_sys'))
from test_dual_sys import fixture


def manifest():
    header = bytearray(BLOCK)
    struct.pack_into('<8sIIQ', header, 0, b'SHNGROOT', 1, 3, 17466130432)
    header[-32:] = hashlib.sha256(header[:-32]).digest()
    return header


def seed(gib=283, fill=b'x'):
    return struct.pack('<8sIIQQQQ', b'DBRDISK1', 1, BLOCK, gib * GIB, 1, 0, BLOCK) + fill * BLOCK


def metadata(disk, generation=2):
    size, regions = packed.regions(disk)
    identity = bytes.fromhex(packed.seed_identity(size, regions))
    meta = bytearray(9277440)
    struct.pack_into('<8sIIQ32sI', meta, 0, b'SHNGDATA', 1, 64, size // BLOCK, identity, generation)
    struct.pack_into('<I', meta, 60, zlib.crc32(meta[:60]))
    meta[BLOCK] = 1
    return meta


class FixedLayoutTest(unittest.TestCase):
    def setUp(self):
        self.disk = fixture(BLOCK, 32, total=124444672, user_start=4444908)
        self.installed = self.split(300)
        self.root = manifest()
        self.seed = seed()
        # Substitute fixture identities only, keeping the production format checks.
        pins = patch.multiple(layout, ROOT_DIGEST=self.root[-32:].hex(),
                              SEED_ID=packed.seed_identity(*packed.regions(self.seed)))
        pins.start()
        self.addCleanup(pins.stop)

    def split(self, gib):
        primary, backup, _ = self.disk.split(gib * GIB, 2)
        return GPT(primary, backup, BLOCK, self.disk.total)

    def test_only_recorded_geometry(self):
        plan = preview(self.disk, self.root)
        self.assertEqual(plan['mode'], 'preview')
        self.assertEqual((plan['unixnu_first_lba'], plan['unixnu_last_lba']), (45801216, 124444415))
        self.assertEqual((plan['macos_bytes'], plan['data_bytes']), (300 * GIB, 283 * GIB))
        self.assertEqual((plan['android_bytes'], plan['metadata_bytes']), (169395437568, 9277440))
        self.assertEqual((plan['data_first_lba'], plan['data_last_lba']), (50067673, 124254424))
        self.assertEqual(sum(plan[k] for k in ('root_reserved_bytes', 'metadata_bytes', 'data_bytes',
                                              'tail_after_data_bytes')), 300 * GIB)
        self.assertFalse(plan['writes_enabled'])
        self.assertEqual(len(self.disk.entries), 2)

    def test_no_capacity_overrides(self):
        for name in ('macos_bytes', 'android_floor'):
            with self.assertRaises(TypeError):
                preview(self.disk, self.root, **{name: 200 * GIB})

    def test_other_disks_and_userdata_start_rejected(self):
        for total, first in ((62000000, 4444908), (248889344, 4444908), (124444672, 4444909)):
            with self.assertRaises(ValueError):
                preview(fixture(BLOCK, 32, total=total, user_start=first), self.root)

    def test_other_mac_partitions_rejected(self):
        for size in (200, 299, 301, 350):
            with self.assertRaisesRegex(ValueError, '300 GiB'):
                preview(self.split(size), self.root)

    def test_existing_never_split(self):
        with patch.object(GPT, 'split', side_effect=AssertionError('attempted to repartition')):
            with self.assertRaisesRegex(ValueError, 'requires'):
                preview(self.installed, self.root)
            plan = preview(self.installed, self.root, seed=self.seed, metadata=metadata(self.seed))
            self.assertEqual(plan['mode'], 'inspect')
            self.assertFalse(plan['writes_enabled'])

    def test_unexpected_existing_data(self):
        with self.assertRaisesRegex(ValueError, 'fresh plan'):
            preview(self.disk, self.root, seed=self.seed, metadata=metadata(self.seed))

    def test_wrong_data_size(self):
        for size in (128, 282, 284):
            other = seed(size)
            with self.assertRaisesRegex(ValueError, '283 GiB'):
                preview(self.installed, self.root, seed=other, metadata=metadata(other))

    def test_same_size_foreign_seed_even_with_matching_header(self):
        other = seed(fill=b'y')
        for disk in (self.seed, other):
            with self.assertRaisesRegex(ValueError, 'seed'):
                preview(self.installed, self.root, seed=other, metadata=metadata(disk))

    def test_bad_gpt_and_wrong_disk_length(self):
        corrupt = bytearray(self.disk.backup)
        corrupt[10] ^= 1
        for backup, total in ((corrupt, self.disk.total), (self.disk.backup, self.disk.total + 1)):
            with self.assertRaises(ValueError):
                GPT(self.disk.primary, backup, BLOCK, total)

    def test_foreign_root_even_with_matching_checksum(self):
        self.root[56] ^= 1
        with self.assertRaisesRegex(ValueError, 'checksum'):
            preview(self.disk, self.root)
        self.root[-32:] = hashlib.sha256(self.root[:-32]).digest()
        with self.assertRaisesRegex(ValueError, 'driver'):
            preview(self.disk, self.root)

    def test_empty_or_first_generation_overlay(self):
        empty = metadata(self.seed)
        empty[BLOCK] = 0
        for meta in (empty, metadata(self.seed, generation=1)):
            with self.assertRaises(ValueError):
                preview(self.installed, self.root, seed=self.seed, metadata=meta)

    def test_metadata_length_crc_and_reserved_bytes(self):
        for offset in (60, 64, None):
            damaged = metadata(self.seed)
            if offset is None:
                damaged.pop()
            else:
                damaged[offset] ^= 1
            with self.assertRaises(ValueError):
                preview(self.installed, self.root, seed=self.seed, metadata=damaged)


if __name__ == '__main__':
    unittest.main()
