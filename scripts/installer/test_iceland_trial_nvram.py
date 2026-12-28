# SPDX-License-Identifier: BSD-2-Clause-Patent
import struct
import unittest
import zlib

import iceland_adt as adt
import iceland_trial_nvram as nv
from test_iceland_adt import _root, _node, TARGETS


def legacy():
    # Synthetic empty bank from the public UniXNU CHRP layout.
    b = bytearray(8192)
    for offset, size, name, checksum in ((0, 32, b'nvram', 0x98),
                                         (32, 2064, b'common', 0x7d),
                                         (2096, 6096, b'free', 0x92)):
        struct.pack_into('<BBH12s', b, offset, 0x70, checksum, size // 16, name)
    struct.pack_into('<I', b, 16, zlib.adler32(b[20:]))
    return bytes(b)


def sample(bank, extra=()):
    return _root(_node(b'chosen', TARGETS[:1] + (
        (b'nvram-bank-size', struct.pack('<I', len(bank))),
        (b'nvram-bank-count', struct.pack('<I', 1)),
        (b'nvram-current-bank', bytes(4)),
        (b'nvram-proxy-data', bank)) + TARGETS[1:] + extra))


class Volatile(unittest.TestCase):
    def test_empty_only(self):
        bank = legacy()
        for bad in (bank[:-1], bank[:80]+b'x'+bank[81:], bytes(8192)):
            with self.assertRaises(ValueError):
                nv.prepare(sample(bad))
        with self.assertRaises(ValueError):
            nv.prepare(sample(bank, ((b'nvram-raw', bytes(4)),)))
        with self.assertRaises(ValueError):
            nv.prepare(sample(bank).replace(b'unique-chip-id', b'unique-chip-ix'))

    def test_bank(self):
        tree = sample(legacy())
        result = nv.prepare(tree)
        self.assertEqual(len(result)-len(tree), 57384)
        props = {}
        adt._offsets(result, chosen=props)
        values = {k: result[a:b] for k, (a, b) in props.items()}
        self.assertEqual(values[b'nvram-raw'], bytes(4))
        self.assertEqual(values[b'nvram-bank-size'], struct.pack('<I', 65536))
        bank = values[b'nvram-proxy-data']
        self.assertEqual(len(bank), 65536)
        self.assertEqual(struct.unpack_from('<IIIBBBBII', bank),
                         (0x4e565633, 65536, 1, 0, 0, 1, 0, 16384, 49152))
        self.assertEqual(bank[24:], b'\xff' * (65536 - 24))
        with self.assertRaises(ValueError):
            nv.prepare(result)
