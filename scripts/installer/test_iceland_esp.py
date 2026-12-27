# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline FAT32 and gzip checks using synthetic files, no mount or firmware."""
import hashlib
import struct
import unittest
from unittest.mock import patch
import zlib

import iceland_esp as esp
import iceland_firstboot as fb
import iceland_layout as layout
import iceland_probe as probe
from test_iceland_adt import fixture as adt
from test_iceland_clean import seed


def inputs():
    config = b'''[boot]
default = "xnu"
timeout = 0
[[entry]]
id = "xnu"
type = "xnu"
path = "Payloads/kernel.macho"
initrd = "Payloads/scratch-data.img"
args = "data-persist=2"
'''
    disk = seed(1)
    sid = layout.packed.seed_identity(*layout.packed.regions(disk))
    kernel = (struct.pack('<II', 0xfeedfacf, 0x100000c) + bytes.fromhex(sid)
              + bytes.fromhex(layout.ROOT_DIGEST)
              + b'IcelandUfs: OPD2513 Data v1 resumed pages=\0'
              + b'NativeRamBlock: OPD2513 refused Data state=\0')
    return {'unixnu.toml': config, 'kernel.macho': kernel, 'kernel.macho.adt': adt(),
            'kernel.macho.gpuaddon': b'gpu' * 800, 'kernel.macho.trustcache': b'trust',
            'scratch-data.img': disk}


def headers():
    shim, uefi = bytearray(fb.SHIM), bytearray(fb.UEFI)
    struct.pack_into('<QQ', shim, 8, 0xa7100000, fb.SHIM + fb.UEFI + fb.ESP)
    shim[56:60] = b'ARM\x64'
    struct.pack_into('<Q4s', uefi, 32, fb.UEFI, b'_FVH')
    return bytes(shim), bytes(uefi)


class EspTests(unittest.TestCase):
    def test_filesystem(self):
        files = inputs()
        # Force entries after this file to use the high word of the start cluster.
        files['kernel.macho'] += bytes(128 << 20)
        image = esp.build_esp(files)
        self.assertIs(type(image), bytes)
        self.assertEqual(len(image), 200 << 20)
        self.assertEqual(fb._payload_files(memoryview(image)), tuple(files[k] for k in
                         ('unixnu.toml', 'kernel.macho', 'scratch-data.img')))
        self.assertEqual(image[0:3], b'\xeb\x58\x90')
        self.assertEqual(image[21], 0xf8)
        self.assertEqual(image[66], 0x29)
        self.assertEqual(struct.unpack_from('<HH', image, 48), (1, 6))
        self.assertEqual(image[:3*512], image[6*512:9*512])
        self.assertEqual(image[512:516], b'RRaA')
        self.assertEqual(image[996:1000], b'rrAa')
        self.assertEqual(image[1020:1024], b'\0\0\x55\xaa')
        data = (32 + 2*797) * 512
        clusters = (len(image) - data) // 2048
        used = 4 + sum((len(b) + 2047) // 2048 for b in files.values())
        self.assertEqual(struct.unpack_from('<II', image, 1000), (clusters - used, 2 + used))
        fat = image[32*512:(32+797)*512]
        self.assertEqual(struct.unpack_from('<II', fat), (0x0ffffff8, 0x0fffffff))
        self.assertFalse(any(fat[4 * (2 + used):]))
        self.assertEqual(image[data:data+12], b'ICELANDESP \x08')
        for cluster, parent in ((3, 0), (4, 3), (5, 4)):
            p = data + (cluster - 2)*2048
            for name, number in ((b'.', cluster), (b'..', parent)):
                self.assertEqual(struct.unpack_from('<11sB', image, p), (name.ljust(11), 16))
                self.assertEqual(struct.unpack_from('<HI', image, p+26), (number, 0))
                p += 32
        # The release parser returns only the config, kernel and seed.
        for short, name in [(b'KERNEL~1ADT', 'kernel.macho.adt'), (b'KERNEL~1GPU', 'kernel.macho.gpuaddon'),
                            (b'KERNEL~1TRU', 'kernel.macho.trustcache')]:
            p = image.index(short, data + 6144, data + 8192)
            lo, size = struct.unpack_from('<HI', image, p + 26)
            hi, = struct.unpack_from('<H', image, p + 20)
            self.assertEqual(hi, 1)
            start = data + ((hi << 16 | lo) - 2)*2048
            self.assertEqual(image[start:start + size], files[name])

    def test_repeatable_pack(self):
        files = inputs()
        shim, uefi = headers()
        packed = esp.pack(shim, uefi, files)
        self.assertEqual(packed[:10], bytes.fromhex('1f8b08000000000002ff'))
        self.assertEqual(packed, esp.pack(shim, uefi, dict(reversed(files.items()))))
        stream = zlib.decompressobj(31)
        raw = memoryview(stream.decompress(packed))
        self.assertTrue(stream.eof)
        self.assertFalse(stream.unused_data)
        self.assertEqual(raw[:fb.SHIM], shim)
        self.assertEqual(raw[fb.SHIM:fb.SHIM+fb.UEFI], uefi)
        self.assertEqual(fb._payload_files(raw[fb.SHIM+fb.UEFI:]), tuple(files[k] for k in
                         ('unixnu.toml', 'kernel.macho', 'scratch-data.img')))

    def test_bad_headers(self):
        files = inputs()
        shim, uefi = headers()
        for a, b in ((shim[:-1], uefi), (shim, uefi + b'x'), (shim.replace(b'ARM', b'arm'), uefi),
                     (shim, uefi.replace(b'_FVH', b'xxxx')), (bytes(24) + shim[24:], uefi),
                     (shim, bytes(40) + uefi[40:])):
            with self.assertRaises(ValueError):
                esp.pack(a, b, files)

    def test_reject_bad_files(self):
        files = inputs()
        config = files['unixnu.toml']
        for change in ({'extra': b'x'}, {'kernel.macho.adt': b''}, {'kernel.macho': bytearray()},
                       {'kernel.macho.gpuaddon': bytes(fb.ESP)}, {'scratch-data.img': seed(2)},
                       {'unixnu.toml': config + bytes(65536)}, {'unixnu.toml': config.replace(b'=2', b'=1')},
                       {'kernel.macho.trustcache': adt()}, {'kernel.macho.adt': b'private'},
                       {'kernel.macho': files['kernel.macho'][:-4]}):
            with self.assertRaises(ValueError):
                esp.build_esp(files | change)
        with self.assertRaises(ValueError):
            esp.build_esp(files, first=0)
        del files['kernel.macho.gpuaddon']
        with self.assertRaises(ValueError):
            esp.build_esp(files)

    def test_legacy_requires_fixed_seed(self):
        files = inputs()
        disk = files['scratch-data.img']
        sid = layout.packed.seed_identity(*layout.packed.regions(disk))
        with self.assertRaises(ValueError):
            esp.build_esp(files, first=False)
        with patch.object(layout, 'SEED_ID', sid), patch.multiple(
                probe, SEED_BYTES=len(disk), SEED_SHA256=hashlib.sha256(disk).hexdigest()):
            with self.assertRaises(ValueError):
                esp.build_esp(files)
            with self.assertRaises(ValueError):
                esp.build_esp(files | {'kernel.macho': b'wrong'}, first=False)
            files['kernel.macho.adt'] = b'legacy'
            image = esp.build_esp(files, first=False)
            self.assertEqual(fb._payload_files(memoryview(image), first=False)[2], disk)


if __name__ == '__main__':
    unittest.main()
