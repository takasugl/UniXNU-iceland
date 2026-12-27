# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The same C gate for mock U-Boot reads and an authenticated lab snapshot."""
import ctypes as ct
import gzip
import hashlib
import io
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

import frozen_gate as gate
import test_adt as adt
import test_iceland_esp as fat
import test_iceland_volume_esp as volume

HERE = Path(__file__).resolve().parent


def host(pins, samples):
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / 'gate'
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2',
                        HERE / 'test_frozen_gate.c', *libs, '-o', binary], check=True, timeout=45)
        return subprocess.run([binary], input=b''.join(pins+samples), timeout=15).returncode


def rehearse(pins, samples, compressed, original):
    """Feed the check-only chain from memory and disallow all writes."""
    h = adt.h
    table = dict(zip(gate.spans(), samples, strict=True))
    source = gate.diagnostic()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        wrapper = path/'host.c'
        library = path/'check.so'
        wrapper.write_text(adt.SHIM)
        (path/'embedded.inc').write_text(gate.constants(pins) + source[source.index('// Preflight for'):])
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-parameter', '-O2', '-shared', '-fPIC', '-I', HERE,
                        wrapper, '-lz', *libs, '-o', library], check=True, timeout=45)
        chain = ct.CDLL(str(library))
        chain.embedded.argtypes = [h.IO, ct.c_int, ct.c_int, ct.c_ulong, ct.c_char_p, ct.c_char_p]
        chain.result.restype = ct.c_void_p
        packed = compressed + bytes(-len(compressed) % h.BLOCK)
        observed = []
        writes = []

        def transfer(write, at, n, target):
            if write:
                writes.append(at)
                return 0
            if at == adt.PAGE and n == 1:
                src = adt.IMAGE
            elif at == h.START and n == 1:
                src = samples[0][:h.BLOCK]
            elif at >= h.START:
                src = table.get((at-h.START, n), b'')
            else:
                pos = at - adt.BOOT
                if pos < 0 or (pos < 41*256 and pos+n > 39*256):
                    return 0
                if pos >= 41*256:
                    pos -= 512
                src = packed[pos*h.BLOCK:(pos+n)*h.BLOCK]
                observed.append(pos)
            if len(src) != n*h.BLOCK:
                return 0
            ct.memmove(target, src, len(src))
            return n

        callback = h.IO(transfer)
        args = (len(compressed), h.sha(compressed), h.sha(original))
        if (chain.embedded(callback, 0, 0, *args) or observed or
                chain.embedded(callback, 1, 0, *args) != 4 or writes or not observed):
            return False
        view = (ct.c_ubyte * len(original)).from_address(chain.result())
        return h.sha(view) == h.sha(original)


class Gate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = [bytes([i+1])*(size*4096) for i, (_, size) in enumerate(gate.spans())]
        cls.pins = [hashlib.sha256(data).digest() for data in cls.samples]

    def test_exact_window_no_tail_and_faults(self):
        chunks = gate.spans()
        self.assertEqual(len(chunks), 78)
        self.assertEqual(chunks[:75], [(32*i,32) for i in range(75)])
        self.assertEqual(chunks[75:], [(2624,32), (264768,32), (78383424,25)])
        self.assertEqual(host(self.pins, self.samples), 0)
        for which in (0, 23, 74, 75, 76, 77):
            pins = self.pins.copy()
            pins[which] = bytes(32)
            self.assertEqual(host(pins, self.samples), 1)

    def test_wrong_inputs_do_not_create_a_policy(self):
        with self.assertRaises(ValueError):
            gate.measure(None, b'', None, bytes(1024), '0'*64, '1'*64)
        for bad in ([], [bytes(32)]*78, self.pins[:-1], self.pins+[bytes(32)]):
            with self.assertRaises(ValueError):
                gate.constants(bad)
        self.assertIn('[78][32]', gate.constants(self.pins))

    def test_actual_loader_check_command(self):
        h = adt.h
        raw = bytearray(zlib.decompress(h.fake_boot(1)[h.BLOCK:], 31))
        raw[adt.A:adt.A+len(adt.CHIP)] = adt.CHIP
        raw[adt.B:adt.B+len(adt.RANDOM)] = adt.RANDOM
        packed = zlib.compress(raw, 1, wbits=31)
        self.assertTrue(rehearse(self.pins, self.samples, packed, raw))
        raw[-1] ^= 1
        self.assertFalse(rehearse(self.pins, self.samples, packed, raw))

    def test_no_handoff_or_legacy_activation(self):
        code = gate.diagnostic()
        self.assertIn('ice_pair_probe(', code)
        self.assertIn('ice_first_adt(unixnu, dst, size, dry)', code)
        self.assertIn('if (!dry ||', code)
        for banned in ('armv8_switch_to_el2', 'cleanup_before_linux', 'SHNGROOT', 'blk_dwrite'):
            self.assertNotIn(banned, code)
        self.assertIn('SHNGROOT', (HERE/'iceland_chain.inc').read_text())


def member(data):
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', fileobj=buf, mode='wb', mtime=0, compresslevel=9) as dst:
        dst.write(data)
    return buf.getvalue()


class Pair(unittest.TestCase):
    """Real signed synthetic tables, sparse regular store and full-size host gzip."""
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.path = Path(tmp.name)/'store'
        synthetic = volume.fixtures.synthetic

        def fixture(path):
            synthetic(path)
            with path.open('r+b') as out:
                out.write(gate.store.store_header(gate.store.PAGES, 5))
                out.seek(gate.store.PAYLOAD_OFFSET + 256*4096 + 32)
                out.write(struct.pack('<4sIQ', b'NXSB', 4096, 262144))

        fixture(cls.path)
        with patch.object(volume.fixtures, 'synthetic', fixture):
            files, proof, _ = volume.inputs()
        cls.raw, cls.proof = proof.mapping, proof.signed
        # Cross the real Android metadata split without relying on host images.
        noise = random.Random(1).randbytes(40 << 20)
        files['kernel.macho.gpuaddon'] = noise
        files['unixnu.toml'] = volume.esp._config(files['unixnu.toml'])
        cls.esp = volume.esp.fat._layout(files)
        cls.gpu = cls.esp.index(noise[:32])
        cls.kernel_pin = gate.fb.digest(files['kernel.macho'])
        cls.esp_pin = gate.fb.digest(cls.esp)
        cls.args = (cls.raw, cls.proof, cls.esp, cls.esp_pin, cls.kernel_pin)
        cls.flags = {
            'ICELAND_SHIM_BOOT_BYTES': str(len(cls.esp)),
            'ICELAND_SHIM_BOOT_CRC32': f'{zlib.crc32(cls.esp):#010x}',
            'ICELAND_FIRST_ADT': 'TRUE',
            'ICELAND_FIRST_CHIP_OFFSET': str(cls.esp.index(adt.CHIP)+36),
            'ICELAND_FIRST_SEED_OFFSET': str(cls.esp.index(adt.RANDOM)+36),
        }
        original = b''.join((*fat.headers(), cls.esp))
        cls.raw_pin = gate.fb.digest(original)
        cls.packed = member(original)
        cls.packed_pin = gate.fb.digest(cls.packed)

    def pair(self, **changes):
        kw = dict(packed=self.packed, packed_pin=self.packed_pin, raw_pin=self.raw_pin,
                  expected_flags=self.flags)
        return gate.verify_pair(self.path, *self.args, **(kw | changes))

    def test_full_pair_and_changed_store(self):
        self.assertEqual(gate.defines(*self.args), self.flags)
        pins, samples = self.pair()
        self.assertEqual(len(pins), 78)
        self.assertEqual(pins, [hashlib.sha256(x).digest() for x in samples])
        with self.path.open('r+b') as stream:
            stream.seek(16*4096)
            stream.write(b'x')
            stream.flush()
            try:
                with self.assertRaisesRegex(ValueError, 'metadata chunk'):
                    self.pair()
            finally:
                stream.seek(16*4096)
                stream.write(b'\0')

    def test_require_build_pins_and_exact_macros(self):
        for key in self.flags:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.pair(expected_flags=self.flags | {key: '0'})
        for changed in (dict(expected_flags=None), dict(expected_flags={}),
                        dict(expected_flags=self.flags | {'extra': 'TRUE'}),
                        dict(packed_pin=self.raw_pin), dict(raw_pin=self.packed_pin)):
            with self.assertRaises(ValueError):
                self.pair(**changed)
        for i, bad in ((0, self.raw[:-1]), (1, self.proof._replace(index=self.proof.index[:-1])),
                       (3, self.kernel_pin), (4, self.esp_pin)):
            with self.assertRaises(ValueError):
                gate.defines(*self.args[:i], bad, *self.args[i+1:])

    def test_bad_placeholders_seed_and_kernel_even_if_repinned(self):
        _, kernel, seed = gate.fb._payload_files(memoryview(self.esp))
        measurement = hashlib.sha384(self.raw).digest()
        for pos, data in ((int(self.flags['ICELAND_FIRST_CHIP_OFFSET']), b'x'),
                          (self.gpu, adt.RANDOM), (self.esp.index(seed), b'x'),
                          (self.esp.index(kernel)+kernel.index(measurement), bytes(48))):
            disk = self.esp[:pos]+data+self.esp[pos+len(data):]
            k = kernel.replace(measurement, data) if len(data) == 48 else kernel
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                gate.defines(self.raw, self.proof, disk, gate.fb.digest(disk), gate.fb.digest(k))

    def test_volatile_kernel_cannot_reuse_frozen_title(self):
        files, proof, _ = volume.inputs()
        files[gate.frozen.CONFIG] = gate.frozen._config(files[gate.frozen.CONFIG])
        for marker in (b'OPD2513 volatile APFS trial', b'_iceland_trial_ready\0',
                       b'_iceland_trial_transfer\0', b'_iceland_trial_barrier\0'):
            kernel = files[gate.frozen.KERNEL] + marker
            disk = gate.frozen.fat._layout(files | {gate.frozen.KERNEL: kernel})
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, 'volatile'):
                gate.defines(proof.mapping, proof.signed, disk, gate.fb.digest(disk), gate.fb.digest(kernel))

    def test_volatile_title_cannot_pair_with_frozen_kernel(self):
        files, proof, _ = volume.inputs()
        files[gate.frozen.CONFIG] = files[gate.frozen.CONFIG].replace(gate.frozen.OLD_TITLE,
                                                                      gate.frozen.VOLATILE_TITLE)
        disk = gate.frozen.fat._layout(files)
        with self.assertRaisesRegex(ValueError, 'config'):
            gate.defines(proof.mapping, proof.signed, disk, gate.fb.digest(disk),
                         gate.fb.digest(files[gate.frozen.KERNEL]))

    def test_single_member_and_limits_even_if_repinned(self):
        for corrupt in (self.packed[:-1], self.packed+b'\0', self.packed+member(b''),
                        self.packed[:4]+b'x'+self.packed[5:], bytes(39 << 20), bytes(68 << 20)):
            with self.assertRaises(ValueError):
                self.pair(packed=corrupt, packed_pin=gate.fb.digest(corrupt))

    def test_arm64_fd_and_exact_esp(self):
        image = bytearray(b''.join((*fat.headers(), self.esp)))
        gate._layout(image, self.esp)
        for pos in (8, 16, 56, gate.fb.SHIM+32, gate.fb.SHIM+40, -1):
            image[pos] ^= 1
            try:
                with self.subTest(pos=pos), self.assertRaises(ValueError):
                    gate._layout(image, self.esp)
            finally:
                image[pos] ^= 1
        with self.assertRaises(ValueError):
            gate._layout(memoryview(image)[:-1], self.esp)


if __name__ == '__main__':
    unittest.main()
