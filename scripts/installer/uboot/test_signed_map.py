# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic host tests. No device, disk image, installation key or boot path."""
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
import uuid

import signed_map as sm

TOOL_PIN = '707d0a4d967c2e8ab381bf1cc7eb760ec72f348d450b187a2bffa47988379354'


class _TestKey:
    """Lives in a single test's private temporary directory."""
    def __init__(self, root):
        self.root = root
        tool = root / 'manifest.py'
        tool.write_bytes(sm._pinned(sm.KIT / 'tools/manifest.py', TOOL_PIN))
        module = runpy.run_path(str(tool))
        self.make = module['make']
        self.private, self.public = root / 'test.pem', root / 'public.pem'
        self.private.touch(mode=0o600, exist_ok=False)
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072',
                        '-out', self.private], cwd=root, check=True, capture_output=True, timeout=60)
        subprocess.run(['openssl', 'pkey', '-in', self.private, '-pubout', '-out', self.public],
                       cwd=root, check=True, capture_output=True, timeout=15)
        # Derive it from this test's public key independently of the envelope.
        self.anchor = module['public_anchor'](self.public)

    def sign(self, raw, generation, identity):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            out = Path(tmp)
            self.make(io.BytesIO(raw), len(raw), self.private, self.public, identity, generation, out)
            return (out / 'manifest.bin').read_bytes()


def sign_for_test(raw: bytes, generation: int, identity: uuid.UUID) -> tuple[bytes, bytes]:
    """Return (envelope, temporary public anchor) for a caller's in-memory lab map.

    Discard the private key before returning. Never use this as a trust source
    for an installation or to provision a persistent identity.
    """
    with tempfile.TemporaryDirectory() as tmp:
        key = _TestKey(Path(tmp))
        return key.sign(raw, generation, identity), key.anchor


def changed(data, index):
    result = bytearray(data)
    result[index] ^= 1
    return bytes(result)


def synthetic(n):
    # Use the existing ICEMAP01 test vectors, including board volume identities.
    if str(sm.UBOOT) not in sys.path:
        sys.path.insert(0, str(sm.UBOOT))
    from test_volume_map import fixture
    return fixture(system=tuple((12+2*i, 1) for i in range(n)), preboot=((2, 1),), root=12, cache=2)


class SignedMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.key = _TestKey(Path(tmp.name))
        cls.raw = synthetic(497)  # two complete blocks and a 16-byte tail
        cls.generation, cls.identity = 11, uuid.uuid4()
        cls.envelope = cls.key.sign(cls.raw, cls.generation, cls.identity)
        cls.args = (cls.raw, cls.envelope, cls.key.anchor, cls.generation, cls.identity)

    def reject(self, index, values):
        for i, value in enumerate(values):
            with self.subTest(argument=index, case=i), self.assertRaises(ValueError):
                sm.verify(*self.args[:index], value, *self.args[index+1:])

    def test_raw_digest_and_exact_tail(self):
        self.assertEqual(sm.verify(*self.args), hashlib.sha384(self.raw).digest())
        for n in (1, 240):
            raw = synthetic(n)
            blob = self.key.sign(raw, self.generation, self.identity)
            self.assertEqual(sm.verify(raw, blob, *self.args[2:]), hashlib.sha384(raw).digest())

    def test_all_blocks_and_tail_checked(self):
        for index, offset in enumerate((128, 4096, len(self.raw)-1)):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, f'block {index}'):
                sm.verify(changed(self.raw, offset), *self.args[1:])

    def test_trust_source(self):
        other, public = sign_for_test(self.raw, self.generation, self.identity)
        self.reject(1, [other])
        self.reject(2, [public, bytes(395), changed(self.key.anchor, 20),
                        self.key.anchor[:-1], self.key.anchor + b'x'])
        self.assertEqual(sm.verify(self.raw, other, public, *self.args[3:]), hashlib.sha384(self.raw).digest())

    def test_required_external_scope(self):
        self.reject(3, [True, 11.0, 0, -1, 10, 12, (1 << 64) + 11])
        self.reject(4, [None, uuid.UUID(int=0), uuid.uuid4(), str(self.identity), self.identity.bytes])
        for i in range(3):
            self.reject(i, [None, bytearray(self.args[i]), memoryview(self.args[i])])

    def test_envelope_and_raw_lengths(self):
        m = self.envelope
        self.reject(1, [m[:544], m[:-1], m+b'x', m+bytes(32), m+m])
        self.reject(0, [self.raw[:256], self.raw[:-1], self.raw[:-16], self.raw+bytes(16),
                        self.raw+bytes(4096), b'ICEMAP01'+bytes(sm.MAX_MAP+8)])

    def test_header_signature_and_table(self):
        self.reject(1, [changed(self.envelope, i) for i in (0, 8, 16, 20, 24, 32, 40, 56, 88, 120,
                                                          152, 160, 543, 544, -1)])

    def test_signed_inconsistent_image_digest(self):
        # Signature and table remain valid for the original data. A block-only
        # implementation would accept the incorrect signed whole-image hash.
        header = changed(self.envelope[:160], 56)
        sig = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', self.key.private],
                                      input=header, timeout=15)
        with self.assertRaisesRegex(ValueError, 'image digest'):
            sm.verify(self.raw, header+sig+self.envelope[544:], *self.args[2:])

    def test_signed_malformed_map(self):
        raw = synthetic(1)
        for malformed in (changed(raw, 8), changed(raw, 40), changed(raw, 80),
                          changed(raw, 136), raw+bytes(16)):
            blob = self.key.sign(malformed, self.generation, self.identity)
            with self.assertRaisesRegex(ValueError, 'ICEMAP01 structure'):
                sm.verify(malformed, blob, *self.args[2:])

    def test_pinned_source(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'tool'
            path.write_bytes(b'not the pinned source')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                sm._pinned(path, TOOL_PIN)
            alias = path.with_suffix('.link')
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                sm._pinned(alias, hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
