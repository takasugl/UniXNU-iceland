# SPDX-License-Identifier: GPL-2.0-or-later
"""Offline cross-build integration is opt-in. No hardware, private account or real OS payload."""
import gzip
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import build_firstboot as tool
import iceland_firstboot as fb
import iceland_layout as layout
import test_iceland_clean as fresh
import test_iceland_firstboot as fixtures

PAGE = 4096


def fake_kit():
    kernel = b'MZ'.ljust(56, b'\0') + b'ARM\x64' + bytes(4)
    dtb = b'\xd0\x0d\xfe\xed' + bytes(32)
    ramdisk = b'\x02\x21\x4c\x18' + bytes(256)
    head = bytearray(PAGE)
    struct.pack_into('<8sI4xI', head, 0, b'ANDROID!', len(kernel), len(ramdisk))
    struct.pack_into('<II', head, 36, PAGE, 2)
    struct.pack_into('<I', head, 1648, len(dtb))
    return bytes(head) + b''.join(v.ljust(PAGE, b'\0') for v in (kernel, ramdisk, dtb)), kernel, dtb


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.kit, kernel, dtb = fake_kit()
        p = patch.multiple(tool, KERNEL=fb.digest(kernel), DTB=fb.digest(dtb))
        p.start()
        self.addCleanup(p.stop)

    def test_kit_structure_and_pairing(self):
        self.assertEqual(tool.kit_info(self.kit), (len(self.kit), fb.digest(self.kit)))
        for offset in (0, 8, 36, 40, 1648, PAGE + 35, 2 * PAGE, 3 * PAGE + 15, len(self.kit) - 1):
            data = bytearray(self.kit)
            data[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                tool.kit_info(bytes(data))
        for bad in (b'', self.kit[:PAGE], self.kit + bytes(PAGE)):
            with self.assertRaises(ValueError):
                tool.kit_info(bad)

    def test_header_and_runtime_pins(self):
        size, sha = tool.kit_info(self.kit)
        binary = b'example'
        values = (b'packed', b'raw', binary)
        header, env = tool.sources(size, sha, *values)
        self.assertIn(f'#define MAINT_KIT_SIZE {size}UL', header)
        self.assertTrue(env.endswith(f'ice_first_kit_size={size}\n'))
        self.assertIn('qcom_android_chain scsi boot_a', env)
        self.assertNotIn('@', header)
        for pin in (sha, fb.STOCK_B_SHA256, fb.digest(values[0]), fb.digest(values[1])):
            self.assertIn(','.join(map(str, bytes.fromhex(pin))), header)
        with self.assertRaises(ValueError):
            tool.check_config('CONFIG_FASTBOOT_FLASH=y\n')

    def test_preflight_before_build(self):
        seed = fresh.seed(1)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, data in [('kit', self.kit), ('seed', seed), ('kernel', b'bad kernel'),
                               ('packed', b'invalid'), ('menu', b'bad bmp')]:
                (root / name).write_bytes(data)
            args = self.inputs(root)
            with patch.object(tool, 'compile_loader') as compile_:
                with self.assertRaises(ValueError):
                    tool.build(args)
                self.assertFalse(args.output.exists())
                args.output.mkdir()
                with self.assertRaises(ValueError):
                    tool.build(args)
                compile_.assert_not_called()

    @staticmethod
    def inputs(root):
        return tool.parser().parse_args([part for k in (
            'uboot', 'boot-files', 'packed', 'kernel', 'seed', 'kit', 'menu', 'output')
            for part in ('--' + k, str(root / k))])

    @unittest.skipUnless(os.environ.get('FIRSTBOOT_SOURCE') and os.environ.get('FIRSTBOOT_MENU'),
                         'set FIRSTBOOT_SOURCE to the OPD Linux tree and FIRSTBOOT_MENU to menu.bmp')
    def test_linux_cross_build(self):
        # Full 203 MiB + 288-byte stream. The synthetic kernel cannot boot.
        source = Path(os.environ['FIRSTBOOT_SOURCE'])
        with tempfile.TemporaryDirectory() as d, patch.object(fixtures, 'ESP', fb.ESP):
            root = Path(d)
            args = self.inputs(root)
            args.uboot = source / 'u-boot'
            args.boot_files = source / 'boot'
            args.menu = Path(os.environ['FIRSTBOOT_MENU'])
            args.kit.write_bytes(self.kit)
            seed = fresh.seed(1)
            args.seed.write_bytes(seed)
            sid = layout.packed.seed_identity(*layout.packed.regions(seed))
            kernel = (struct.pack('<II', 0xfeedfacf, 0x100000c) + bytes.fromhex(sid)
                      + bytes.fromhex(layout.ROOT_DIGEST) + b'IcelandUfs: OPD2513 Data v1 resumed pages=\0'
                      + b'NativeRamBlock: OPD2513 refused Data state=\0'
                      + random.Random(42).randbytes(40 << 20))
            args.kernel.write_bytes(kernel)
            args.packed.write_bytes(gzip.compress(fixtures.payload(kernel, seed), compresslevel=1, mtime=0))
            report = tool.build(args)
            template = (args.output / 'template.bin').read_bytes()
            self.assertEqual(fb._streams(template)[0], (args.output / 'loader.gz').read_bytes())
            self.assertEqual(report['template_sha256'], fb.digest(template))
            self.assertEqual(report['seed_id'], sid)
            self.assertFalse(report['device_tested'])
            self.assertFalse((args.output / 'boot_b.img').exists())
            self.assertEqual(fb.extract_seed(template, template_sha256=fb.digest(template)), seed)
            print('Cross-build OK. Synthetic U-Boot gzip bytes:', report['loader_bytes'])


if __name__ == '__main__':
    unittest.main()
