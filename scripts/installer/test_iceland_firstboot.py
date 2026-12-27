# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic offline first-boot tests. No firmware, keys or devices required."""
import gzip
import hashlib
from pathlib import Path
import random
import struct
import unittest
from unittest.mock import patch

import iceland_firstboot as fb
import iceland_layout as layout
from test_iceland_adt import fixture as blank_adt


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


# Scaled-down test partitions, preserving the same block/gap geometry.
M = 8192
PAGE = 4096
ESP = 2 << 20
KIT = b'K' * PAGE
FAT_START = 32 * 512
FAT_BYTES = 797 * 512
DATA_START = FAT_START + FAT_BYTES * 2
CLUSTER = 2048


def stock(marker):
    buf = bytearray(96 * M)
    struct.pack_into('<8s9I', buf, 0, b'ANDROID!', 40 * M, 0, 0, 1584, 0, 0, 0, 0, 4)
    buf[PAGE + 56:PAGE + 60] = b'ARM\x64'
    buf[PAGE + 200] = marker
    buf[40 * M:40 * M + 24] = bytes([marker]) * 24
    vb = 40 * M + PAGE
    struct.pack_into('>4sIIQQI', buf, vb, b'AVB0', 1, 0, 576, 1536, 2)
    struct.pack_into('>4sIIQQQ', buf, len(buf) - 64, b'AVBf', 1, 0, vb, vb, 2368)
    return bytes(buf)


def entry(name, short, first, length=0):
    """Build a UEFI-visible FAT long name plus its checksummed short entry."""
    directory = bytearray(32)
    struct.pack_into('<11sB', directory, 0, short, 32 if length else 16)
    struct.pack_into('<HI', directory, 26, first, length)
    if not name:
        return directory
    checksum = 0
    for byte in short:
        checksum = (((checksum & 1) << 7) + (checksum >> 1) + byte) & 255
    for index in range(0, len(name), 13):
        last = index + 13 >= len(name)
        lfn = bytearray(32)
        lfn[0], lfn[11], lfn[13] = 1 + index // 13 + 64 * last, 15, checksum
        piece = name[index:index + 13].encode('utf-16le')
        if len(piece) < 26:
            piece = (piece + b'\0\0').ljust(26, b'\xff')
        lfn[1:11], lfn[14:26], lfn[28:32] = piece[:10], piece[10:22], piece[22:]
        directory = lfn + directory
    return directory


def payload(kernel, seed, *, args='data-persist=2', initrd='scratch-data.img', dirty=False, adt=None):
    config = f'''[boot]
default = "xnu"
timeout = 0
[[entry]]
id = "xnu"
type = "xnu"
path = "Payloads/kernel.macho"
initrd = "Payloads/{initrd}"
args = "{args}"
'''.encode()
    fat = bytearray(ESP)
    struct.pack_into('<HBHB', fat, 11, 512, 4, 32, 2)
    struct.pack_into('<IIII', fat, 32, ESP // 512, FAT_BYTES // 512, 0, 2)
    fat[71:90] = b'ICELANDESP FAT32   '
    fat[510:512] = b'\x55\xaa'
    next_cluster = 6

    def store(first, blob):
        at = DATA_START + (first - 2) * CLUSTER
        fat[at:at + len(blob)] = blob
        last = first + (len(blob) - 1) // CLUSTER
        for index in range(first, last + 1):
            struct.pack_into('<I', fat, FAT_START + index * 4,
                             0x0fffffff if index == last else index + 1)
        return last + 1

    store(2, entry('', b'EFI        ', 3))
    store(3, entry('UniXNU', b'UNIXNU     ', 4))
    files = b''
    for name, short, data in [('kernel.macho.gpuaddon', b'KERNEL~1GPU', b'addon'),
                              ('kernel.macho.trustcache', b'KERNEL~1TRU', b'trust'),
                              ('scratch-data.img', b'SCRATC~1IMG', seed),
                              ('kernel.macho.adt', b'KERNEL~1ADT', blank_adt() if adt is None else adt),
                              ('kernel.macho', b'KERNEL~1MAC', kernel)]:
        files += entry(name, short, next_cluster, len(data))
        next_cluster = store(next_cluster, data)
    store(5, files)
    store(4, entry('Payloads', b'PAYLOADS   ', 5)
          + entry('unixnu.toml', b'UNIXNU~1TOM', next_cluster, len(config)))
    store(next_cluster, config)
    fat[FAT_START + FAT_BYTES:DATA_START] = fat[FAT_START:FAT_START + FAT_BYTES]
    if dirty:
        fat[-1] = 1
    raw = bytearray(fb.SHIM + fb.UEFI) + fat
    struct.pack_into('<QQ', raw, 8, 0xa7100000, len(raw))
    raw[56:60] = b'ARM\x64'
    struct.pack_into('<Q4s', raw, fb.SHIM + 32, fb.UEFI, b'_FVH')
    return bytes(raw)


class FirstBootTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = stock(1), stock(2)
        p = patch.multiple(fb, M=M, UEFI=PAGE, ESP=ESP, STOCK_A_SHA256=sha(self.a),
                           STOCK_B_SHA256=sha(self.b))
        p.start()
        self.addCleanup(p.stop)
        self.seed = (struct.pack('<8sIIQQQQ', b'DBRDISK1', 1, PAGE, layout.DATA_BYTES, 1, 0, PAGE)
                     + b'S' * PAGE)
        self.sid = layout.packed.seed_identity(*layout.packed.regions(self.seed))
        self.kernel = (struct.pack('<II', 0xfeedfacf, 0x100000c) + bytes.fromhex(self.sid)
                       + bytes.fromhex(layout.ROOT_DIGEST)
                       + b'IcelandUfs: OPD2513 Data v1 resumed pages=\0'
                       + b'NativeRamBlock: OPD2513 refused Data state=\0'
                       + random.Random(42).randbytes(400000))
        self.pins = dict(seed_sha256=sha(self.seed), kernel_sha256=sha(self.kernel),
                         kit_sha256=sha(KIT), kit_size=len(KIT))
        self.boot = dict(boot_a_sha256=sha(self.a), boot_b_sha256=sha(self.b),
                         slot='b', successful=True, unlocked=True)

    def parts(self, *, replace=None, **kwargs):
        raw = payload(self.kernel, self.seed, **kwargs)
        packed = gzip.compress(raw, compresslevel=1, mtime=0)
        menu = (Path(__file__).resolve().parent / 'uboot' / 'loader.env').read_bytes().strip().replace(b'\n', b'\0')
        loader = (bytes(56) + b'ARM\x64\0' + menu + b'\0ice_first_kit_size=4096\0'
                  + b'ice_abl_slot\0ICESEL02\0ICEMNT02\0ICEADT01\0'
                  + b''.join(hashlib.sha256(v).digest() for v in (KIT, self.b, packed, raw)))
        if replace:
            loader = loader.replace(*replace)
        return gzip.compress(loader, mtime=0), packed

    def make(self):
        return fb.export_template(*self.parts(), **self.pins)

    def test_no_install_with_private_or_ambiguous_adt(self):
        shared = blank_adt()
        for name in (b'patch-not-found', b'unique-chip-id', b'random-seed'):
            data = bytearray(shared)
            if name not in data:
                data.extend(b'X')
            else:
                data[data.index(name) + 36] = 77
            with self.assertRaises(ValueError):
                fb.export_template(*self.parts(adt=bytes(data)), **self.pins)
        with self.assertRaises(ValueError):
            fb.export_template(*self.parts(replace=(b'ICEADT01', b'ICEADT00')), **self.pins)

    def test_roundtrip_and_readback(self):
        template = self.make()
        proof = sha(template)
        report = fb.verify_template(template, template_sha256=proof,
                                    kit_size=len(KIT), kit_sha256=sha(KIT))
        self.assertEqual(report['origin_sha256'], sha(self.b))
        self.assertEqual(fb.extract_seed(template, template_sha256=proof), self.seed)
        result = fb.build(self.a, self.b, template, template_sha256=proof, **self.boot)
        self.assertEqual(result.boot_a, self.b)
        self.assertEqual(result.report['seed_id'], self.sid)
        self.assertTrue(result.report['write_boot_a'])
        self.assertFalse(result.report['writes_enabled'])
        self.assertEqual(result.report['boot_b_sha256'], sha(result.boot_b))
        self.assertEqual(result.boot_b[40*M:42*M], self.b[40*M:42*M])
        self.assertEqual(result.boot_b[-M:], self.b[-M:])
        self.assertEqual(result.boot_b[12:PAGE], self.b[12:PAGE])
        self.assertEqual(self.b, stock(2))
        loader, packed = self.parts()
        self.assertEqual(result.boot_b[PAGE:PAGE+len(loader)], loader)
        self.assertEqual(result.boot_b[M:40*M], packed[:39*M])
        end = len(packed) + 3*M
        self.assertEqual(result.boot_b[42*M:end], packed[39*M:])
        self.assertEqual(result.boot_b[end:], self.b[end:])
        fb.verify_readback(result, result.boot_a, result.boot_b)
        for pos in (PAGE + 1, 40*M + 1, 42*M + 1, 96*M - 1):
            damaged = bytearray(result.boot_b)
            damaged[pos] ^= 1
            with self.assertRaises(ValueError):
                fb.verify_readback(result, result.boot_a, bytes(damaged))
        with self.assertRaises(ValueError):
            fb.verify_readback(result, self.a, result.boot_b)

    def test_already_mirrored_does_not_request_a(self):
        t = self.make()
        result = fb.build(self.b, self.b, t, template_sha256=sha(t),
                          **dict(self.boot, boot_a_sha256=sha(self.b)))
        self.assertFalse(result.report['write_boot_a'])

    def test_stock_checks_and_slot_are_mandatory(self):
        t = self.make()
        options = dict(self.boot, template_sha256=sha(t))
        for fields in (dict(slot=None), dict(slot='a'), dict(successful=False),
                       dict(unlocked=1), dict(successful='yes'), dict(unlocked=False),
                       dict(boot_a_sha256=sha(self.b)), dict(boot_b_sha256=sha(self.a)),
                       dict(template_sha256=sha(self.a))):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                fb.build(self.a, self.b, t, **dict(options, **fields))
        unknown = stock(3)
        for a, b in [(self.a, unknown), (unknown, self.b), (self.a, self.a), (self.b, self.a)]:
            with self.assertRaises(ValueError):
                fb.build(a, b, t, **dict(options, boot_a_sha256=sha(a), boot_b_sha256=sha(b)))

    def test_corrupt_stock_even_if_pins_change(self):
        t = self.make()
        for pos in [0, 40, 1580, PAGE + 56, len(self.a)-64, 40*M+PAGE]:
            damaged = bytearray(self.a)
            damaged[pos] ^= 1
            a = bytes(damaged)
            with patch.object(fb, 'STOCK_A_SHA256', sha(a)), self.assertRaises(ValueError):
                fb.build(a, self.b, t, template_sha256=sha(t), **dict(self.boot, boot_a_sha256=sha(a)))

    def test_loader_binding_and_framing(self):
        for wrong in (b'qcom_android_chain scsi boot_a', b'ice_rescue', b'Maintenance Center',
                      b'opd_menu_default=macos', b'ice_first_kit_size=4096',
                      bytes.fromhex(sha(KIT)), bytes.fromhex(sha(self.b))):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                fb.export_template(*self.parts(replace=(wrong, b'bad')), **self.pins)
        loader, packed = self.parts()
        for left, right in [(loader + b'junk', packed), (loader, packed + b'junk'),
                            (loader, packed[:-1]), (loader, packed + gzip.compress(b'2'))]:
            with self.assertRaises(ValueError):
                fb.export_template(left, right, **self.pins)
        t = self.make()
        for v in (t[:-1], t + b'junk', t[:-1] + bytes([t[-1] ^ 1])):
            with self.assertRaises(ValueError):
                fb.extract_seed(v, template_sha256=sha(v))
        for name, value in [('kit_size', len(KIT) * 2), ('kit_sha256', sha(self.b))]:
            opts = dict(kit_size=len(KIT), kit_sha256=sha(KIT))
            opts[name] = value
            with self.assertRaises(ValueError):
                fb.verify_template(t, template_sha256=sha(t), **opts)

    def test_private_seed_and_unbound_kernel_rejected(self):
        self.assertEqual(fb.verify_kernel(self.kernel, self.seed), self.sid)
        with patch.object(layout, 'SEED_ID', self.sid), self.assertRaises(ValueError):
            self.make()
        for k in (self.kernel.replace(bytes.fromhex(self.sid), b'X'*32),
                  self.kernel + bytes.fromhex(layout.SEED_ID), self.kernel + bytes.fromhex(self.sid)):
            with self.assertRaises(ValueError):
                fb.verify_kernel(k, self.seed)
        parts = self.parts()
        for field in ('seed_sha256', 'kernel_sha256'):
            with self.assertRaises(ValueError):
                fb.export_template(*parts, **dict(self.pins, **{field: sha(b'other')}))

    def test_config_and_stale_esp_rejected(self):
        for kwargs in [dict(args='data-persist=2 data-reset=1'), dict(args='data-persist=1'),
                       dict(initrd='other.img'), dict(dirty=True)]:
            with self.assertRaises(ValueError):
                fb.export_template(*self.parts(**kwargs), **self.pins)


if __name__ == '__main__':
    unittest.main()
