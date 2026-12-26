# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests for signed stock proofs and update isolation. Disposable test keys only."""
import gzip
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import iceland_firstboot as fb
import iceland_media as media
import iceland_origin as origin
import iceland_update as up
import test_iceland_firstboot as fixtures
from linux import start
from test_start import cpio, images
from uboot import build_firstboot, sign_first


def direct_boot(packed):
    dtb = bytearray(40) + b'oneplus,opd2513\0oneplus,iceland\0'
    struct.pack_into('>II', dtb, 0, 0xd00dfeed, len(dtb))
    kernel = packed + dtb
    header = bytearray(4096)
    struct.pack_into('<8s9I', header, 0, b'ANDROID!', len(kernel), 0, 0, 1584, 0, 0, 0, 0, 4)
    struct.pack_into('<I', header, 1580, 4096)
    return bytes(header + kernel + bytes(4096 + (-len(kernel)) % 4096))


class OriginTests(unittest.TestCase):
    def kit_image(self):
        archive = subprocess.check_output(['lz4', '-q', '-l', '-c'], input=cpio(self.entries))
        return images(archive)[start.KIT]

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.material = self.root / 'build'
        self.material.mkdir()
        self.key, self.pub = self.root / 'temporary.key', self.root / 'check.pub'
        up._openssl('genpkey', '-algorithm', 'ED25519', '-out', self.key)
        self.key.chmod(0o600)
        up._openssl('pkey', '-in', self.key, '-pubout', '-out', self.pub)
        self.entries = {'init': b'rescue/mainline-init', 'rescue/mainline-init': b'init',
                        'etc/iceland/update.pub': self.pub.read_bytes(), start.OPERATOR: b'v0.2'}
        self.entries.update({'opt/iceland/tablet.py': b'fixture',
                             'opt/UniXNU/scripts/dual_sys/gpt.py': b'fixture',
                             'opt/UniXNU/drivers/DarwinBoot/Test/packed_ramdisk.py': b'fixture'})
        for name in (*start.COMMON_MODULES, *start.INSTALL_MODULES):
            self.entries['opt/iceland/iceland_' + name + '.py'] = b'fixture'
        self.kit = self.kit_image()
        kernel, _, tree = start._segments(self.kit)
        for p in [patch.object(fixtures, 'KIT', self.kit), patch.multiple(up, UEFI=4096, ESP=fixtures.ESP),
                  patch.multiple(build_firstboot, KERNEL=fb.digest(kernel), DTB=fb.digest(tree))]:
            p.start()
            self.addCleanup(p.stop)
        self.f = fixtures.FirstBootTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        loader, packed = self.f.parts()
        binary = gzip.decompress(loader).replace(b'ice_first_kit_size=4096', f'ice_first_kit_size={len(self.kit)}'.encode())
        self.t = fb.export_template(gzip.compress(binary, mtime=0), packed, **self.f.pins)
        self.boot = fb.build(self.f.a, self.f.b, self.t, template_sha256=fb.digest(self.t), **self.f.boot)
        self.out = self.root / 'signed'
        self.template = self.material / 'template.bin'
        self.resident = self.material / 'resident.img'
        self.template.write_bytes(self.t)
        self.resident.write_bytes(self.kit)

    def sign(self):
        sign_first.sign(template=self.template, resident=self.resident, key=self.key, out=self.out)
        raw, sig, files = media.board(self.out, self.pub)
        self.assertEqual(files, {'template.bin': self.t, 'resident.img': self.kit})
        return raw, sig

    def test_board_proof_and_reconstruction(self):
        raw, sig = self.sign()
        self.assertEqual({p.name for p in self.out.iterdir()},
                         {'manifest.json', 'manifest.sig', 'template.bin', 'resident.img'})
        self.assertEqual(origin.proof(raw, sig, self.pub), media.describe(self.out))
        result = origin.verify(raw, sig, self.pub, self.boot.boot_b, self.f.b, self.kit)
        self.assertEqual(result['seed'], self.f.seed)
        self.assertEqual(result['seed_id'], self.f.sid)
        self.assertEqual(result['installed'], fb.digest(self.boot.boot_b))
        self.assertEqual(result['boot_b_sha256'], result['installed'])
        self.assertEqual(result['base'], fb.STOCK_B_SHA256)
        self.assertEqual(result['kit'], fb.digest(self.kit))
        self.assertEqual(result['size'], len(self.kit))
        self.assertEqual(result['template_sha256'], fb.digest(self.t))
        self.assertEqual(result['kernel_sha256'], fb.digest(self.f.kernel))

    def test_tamper_gap_tail_padding_loader_stream_and_kit(self):
        raw, sig = self.sign()
        m = fb.M
        for offset in [0, 8, 4097, m - 1, m + 30, 40*m, 42*m + 1, 90*m, 96*m - 1]:
            image = bytearray(self.boot.boot_b)
            image[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                origin.verify(raw, sig, self.pub, bytes(image), self.f.b, self.kit)
        with self.assertRaises(ValueError):
            origin.verify(raw, sig, self.pub, self.boot.boot_b, self.f.a, self.kit)
        with self.assertRaises(ValueError):
            origin.verify(raw, sig, self.pub, self.boot.boot_b, self.f.b, self.kit[:-1] + b'X')

    def test_proof_authentication_and_schema(self):
        raw, sig = self.sign()
        with self.assertRaises((up.UpdateError, ValueError)):
            origin.proof(raw, sig[:63] + bytes([sig[63] ^ 1]), self.pub)
        doc = media.describe(self.out)
        for bad in (dict(doc, schema='ICEMNT02'), dict(doc, device='OPD2512'), dict(doc, files={}),
                    dict(doc, extra='x'), dict(doc, files=dict(doc['files'], **{'template.bin': [True, 'f'*64]}))):
            data = up._canonical(bad)
            path = self.root / 'bad.json'
            path.write_bytes(data)
            signature = up._openssl('pkeyutl', '-sign', '-rawin', '-inkey', self.key, '-in', path)
            with self.assertRaises(ValueError):
                origin.proof(data, signature, self.pub)

    def test_different_update_seed_or_kernel(self):
        payload = direct_boot(self.f.parts()[1])
        origin.validate_update(payload, self.f.sid)
        for sid in (fb.layout.SEED_ID, 'e'*64):
            with self.assertRaises(ValueError):
                origin.validate_update(payload, sid)
        self.f.kernel = self.f.kernel.replace(bytes.fromhex(self.f.sid), b'Z'*32)
        for bad in (direct_boot(self.f.parts()[1]), payload[:-1], self.boot.boot_b, self.t):
            with self.assertRaises((ValueError, up.UpdateError)):
                origin.validate_update(bad, self.f.sid)

    def test_resident_trust_and_mode(self):
        der = up._openssl('pkey', '-in', self.key, '-pubout', '-outform', 'DER')
        sign_first.check_resident(self.kit, der)
        with self.assertRaises(ValueError):
            sign_first.check_resident(self.kit, der[:-1] + bytes([der[-1] ^ 1]))
        for name, content in ((start.FIRST, b'OPD2513-stock-v1'), (start.DIAG, b'test'),
                              (start.OPERATOR, b''), ('etc/iceland/update.pub', b'bad key'),
                              ('opt/iceland/iceland_origin.py', b''),
                              ('opt/iceland/iceland_install_ui.py', b''),
                              ('opt/UniXNU/scripts/dual_sys/gpt.py', b''),
                              ('opt/iceland/owner.key', b'-----BEGIN PRIVATE KEY-----')):
            with self.subTest(name=name), patch.dict(self.entries, {name: content}):
                with self.assertRaises(ValueError):
                    sign_first.check_resident(self.kit_image(), der)

    def test_signing_does_not_publish_bad_inputs(self):
        args = dict(template=self.template, resident=self.resident, key=self.key, out=self.out)
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            sign_first.sign(**args)
        self.key.chmod(0o600)
        copy = self.material / 'bad-key-location'
        self.key.rename(copy)
        with self.assertRaises(ValueError):
            sign_first.sign(**dict(args, key=copy))
        copy.rename(self.key)
        self.template.write_bytes(self.t[:-1])
        with self.assertRaises(ValueError):
            sign_first.sign(**args)
        self.assertFalse(self.out.exists())
        self.assertEqual({p.name for p in self.material.iterdir()}, {'template.bin', 'resident.img'})


if __name__ == '__main__':
    unittest.main()
