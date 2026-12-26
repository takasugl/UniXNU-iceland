#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Compile the actual maint.inc against a RAM-only U-Boot harness, never U-Boot."""
import ctypes as ct
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

BLOCK = 4096
MIB = 1 << 20
START = 45801216
TAIL = START + 78512128
ORIGIN = bytes([0x42]) * 32
KIT = b'K' * 5301
STOCK = (0, 32, 0, bytes(32))
ZERO = bytes(BLOCK)
IO = ct.CFUNCTYPE(ct.c_ulong, ct.c_int, ct.c_uint64, ct.c_ulong, ct.c_void_p)


def sha(data):
    return hashlib.sha256(data).digest()


def frame(data):
    prefix = data.ljust(BLOCK - 32, b'\0')
    return prefix + sha(prefix)


def header(image=KIT, origin=ORIGIN):
    return frame(struct.pack('<8sII32s32s', b'ICEMNT02', 2, len(image), sha(image), origin))


def selector(gen, active, other=STOCK, trial=False):
    return frame(struct.pack('<8sQIIII32sIII32s', b'ICESEL02', gen, trial, *active, *other))


def record(idx, data):
    return idx, 36 + idx, len(data), sha(data)


def authorization(rec, *, repo='test/board', signature=b'S' * 64):
    _, ver, size, digest = rec
    doc = dict(device='OPD2513', file='boot.img', kind='boot', profile='unixnu-300g-data-283g',
               repo=repo, schema=1, sha256=digest.hex(), size=size, version=ver)
    raw = (json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n').encode()
    return frame(struct.pack('<I', len(raw)) + signature + raw)


def fake_boot(idx, extra=0):
    # Stream a synthetic 203 MiB + 288-byte expanded image through gzip.
    raw_bytes = 288 + 203 * MIB
    header = bytearray(512)
    header[0] = idx
    struct.pack_into('<QQ', header, 8, 0xa7100000, raw_bytes)
    header[56:60] = b'ARM\x64'
    struct.pack_into('<Q4s', header, 288 + 32, 3 * MIB, b'_FVH')
    esp = bytearray(512)
    struct.pack_into('<H', esp, 11, 512)
    struct.pack_into('<I', esp, 32, 200 * MIB // 512)
    esp[71:90] = b'ICELANDESP FAT32   '
    esp[510:] = b'\x55\xaa'
    stream = zlib.compressobj(1, wbits=31)
    payload = stream.compress(header + bytes(288 + 3 * MIB - len(header)) + esp)
    blank = bytes(MIB)
    for _ in range(199):
        payload += stream.compress(blank)
    payload += stream.compress(bytes(MIB - len(esp) + extra)) + stream.flush()
    payload += b'\xd0\x0d\xfe\xed' + bytes(64)
    page = bytearray(BLOCK)
    struct.pack_into('<8s9I', page, 0, b'ANDROID!', len(payload), 0, 0, 1584, 0, 0, 0, 0, 4)
    struct.pack_into('<I', page, 1580, 4096)
    return bytes(page) + payload + bytes(BLOCK + (-len(payload)) % BLOCK)


def bootconfig(data, checksum=None, padding=0):
    total = sum(data) if checksum is None else checksum
    return b'070701' + data + struct.pack('<II', len(data), total) + b'#BOOTCONFIG\n' + bytes(padding)


class MaintTests(unittest.TestCase):
    repo = "test/board"

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        lib = Path(tmp.name) / 'maint.so'
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-parameter', '-shared', '-fPIC', '-DMAINT_REPO=' + json.dumps(cls.repo),
                        str(Path(__file__).with_name('host_maint.c')), '-lz',
                        *([] if sys.platform == 'darwin' else ['-lcrypto']), '-o', str(lib)], check=True)
        cls.host = ct.CDLL(str(lib))
        cls.host.host_run.argtypes = [IO, ct.c_int, ct.c_int, ct.c_int, ct.c_char_p,
                                      ct.c_char_p, ct.c_char_p, ct.c_ulong]
        cls.host.host_slot.restype = ct.c_char_p
        cls.first, cls.second = fake_boot(1), fake_boot(2)
        cls.a = record(1, cls.first)
        cls.b = record(2, cls.second)

    def setUp(self):
        self.trial = selector(2, self.a, self.b, True)
        self.blocks = {START: b'SHNGROOT'.ljust(BLOCK, b'\0'), TAIL: header(),
                       TAIL + 1: selector(1, self.a), TAIL + 2: self.trial,
                       TAIL + 3: self.trial, TAIL + 512: authorization(self.a),
                       TAIL + 513: authorization(self.b), TAIL + 4 * 256: KIT.ljust(2 * BLOCK, b'\0'),
                       TAIL + 200 * 256: self.first, TAIL + 268 * 256: self.second}
        self.writes, self.unexpected = [], []
        self.io_fault = ''

    def transfer(self, write, lba, count, buf):
        if write:
            self.writes.append((lba, count))
            if (lba, count) != (TAIL + 3, 1) or ct.string_at(buf, BLOCK) != ZERO:
                self.unexpected.append((lba, count))
                return 0
            if self.io_fault == 'write':
                return 0
            if self.io_fault != 'ignored':
                self.blocks[lba] = ZERO
            return 1
        if self.io_fault == 'readback' and lba == TAIL + 3 and self.writes:
            return 0
        if self.io_fault == 'marker-change' and lba == TAIL + 268 * 256:
            self.blocks[TAIL + 3] = ZERO
        if self.io_fault == 'selector-change' and lba == TAIL + 268 * 256:
            self.blocks[TAIL + 2] = selector(3, self.a)
        if self.io_fault == 'short' and lba == TAIL + 268 * 256:
            return count - 1
        for base, data in self.blocks.items():
            start = (lba - base) * BLOCK
            stop = start + count * BLOCK
            if 0 <= start and stop <= len(data):
                ct.memmove(buf, data[start:stop], count * BLOCK)
                return count
        self.unexpected.append((lba, count))
        return 0

    def boot(self, *, rescue=False, check=False, fault=0, args=b'', initrd=b''):
        result = self.host.host_run(IO(self.transfer), rescue, check, fault, sha(KIT),
                                    args, initrd, len(initrd))
        self.assertEqual(self.unexpected, [])
        return result

    def test_trial_once_and_automatic_fallback(self):
        self.assertEqual(self.boot(check=True), 4)
        self.assertEqual(self.writes, [])
        self.assertEqual(self.boot(), 2)
        self.assertEqual(self.blocks[TAIL + 3], ZERO)
        self.assertEqual(self.boot(), 1)
        self.assertEqual(self.writes, [(TAIL + 3, 1)])

    def test_commit_and_rollback_without_writes(self):
        self.blocks[TAIL + 1] = selector(3, self.b, self.a)
        self.assertEqual(self.boot(), 2)
        self.blocks[TAIL + 2] = selector(4, self.a, self.b)
        self.assertEqual(self.boot(), 1)
        self.blocks[TAIL + 1] = selector(5, STOCK, self.a)
        self.assertEqual(self.boot(), 0)
        self.assertEqual(self.writes, [])

    def test_marker_mismatch_and_corrupt_selector(self):
        self.blocks[TAIL + 3] = selector(3, self.a, self.b, True)
        self.assertEqual(self.boot(), 1)
        self.blocks[TAIL + 2] = self.trial[:100] + ZERO[100:]
        self.assertEqual(self.boot(), 1)
        self.blocks[TAIL + 1] = ZERO
        self.assertEqual(self.boot(), 0)
        self.assertEqual(self.writes, [])

    def test_no_trial_on_bad_write_or_readback(self):
        for fault in ('write', 'ignored', 'readback'):
            self.writes.clear()
            self.io_fault = fault
            self.blocks[TAIL + 3] = self.trial
            self.assertEqual(self.boot(), 1)
            self.assertEqual(self.writes, [(TAIL + 3, 1)])

    def test_trial_only_after_full_validation(self):
        for failure in ('marker-change', 'selector-change', 'short'):
            self.blocks[TAIL + 2] = self.blocks[TAIL + 3] = self.trial
            self.io_fault = failure
            self.assertEqual(self.boot(), 1)
            self.assertEqual(self.writes, [])
        self.io_fault = ''
        self.blocks[TAIL + 2] = self.blocks[TAIL + 3] = self.trial
        for page in (ZERO, authorization(self.a), authorization(self.b, repo='other/repo'),
                     authorization(self.b, signature=bytes(64)), authorization(self.b)[:300] + ZERO[300:]):
            self.blocks[TAIL + 513] = page
            self.assertEqual(self.boot(), 1)
            self.assertEqual(self.writes, [])
        broken = bytes(len(self.second))
        rec = record(2, broken)
        self.blocks[TAIL + 268 * 256] = broken
        self.blocks[TAIL + 513] = authorization(rec)
        self.blocks[TAIL + 2] = self.blocks[TAIL + 3] = selector(4, self.a, rec, True)
        self.assertEqual(self.boot(), 1)
        self.assertEqual(self.writes, [])

    def test_candidate_and_active_corruption(self):
        self.io_fault = 'short'
        self.assertEqual(self.boot(), 1)
        self.io_fault = ''
        self.blocks[TAIL + 3] = self.trial
        self.blocks[TAIL + 268 * 256] = bytes(len(self.second))
        self.assertEqual(self.boot(), 1)
        self.assertEqual(self.writes, [])
        self.blocks[TAIL + 200 * 256] = bytes(len(self.first))
        self.assertEqual(self.boot(), 0)

    def test_gzip_bounds_and_android_header(self):
        self.blocks[TAIL + 2] = ZERO
        for offset, value in [(0, 0), (8, 0xffffffff), (40, 3), (BLOCK + 3, 8), (-1, 1)]:
            data = bytearray(self.first)
            if offset == 8:
                struct.pack_into('<I', data, offset, value)
            else:
                data[offset] = value
            self.blocks[TAIL + 200 * 256] = bytes(data)
            self.blocks[TAIL + 1] = selector(1, record(1, data))
            self.blocks[TAIL + 512] = authorization(record(1, data))
            self.assertEqual(self.boot(), 0)
        long = fake_boot(1, extra=2)
        self.blocks[TAIL + 200 * 256] = long
        self.blocks[TAIL + 1] = selector(1, record(1, long))
        self.blocks[TAIL + 512] = authorization(record(1, long))
        self.assertEqual(self.boot(), 0)

    def test_bad_selection_fields(self):
        self.blocks[TAIL + 1] = ZERO
        for bad in (selector(1, (0, 31, 0, bytes(32))), selector(0, self.a), selector(1 << 63, self.a),
                    selector(1, self.a, self.a, True), selector(2, self.b, self.a, True),
                    selector(3, self.a, self.b, 2), selector(3, self.a, (3, *self.b[1:]), True),
                    selector(3, self.a, (2, 38, 69 * MIB, self.b[-1]), True)):
            self.blocks[TAIL + 2] = self.blocks[TAIL + 3] = bad
            self.assertEqual(self.boot(), 0)
        self.blocks[TAIL + 1] = selector(2, self.a)
        self.blocks[TAIL + 2] = selector(2, self.b)
        self.assertEqual(self.boot(), 0)
        self.blocks[TAIL + 2] = selector(2, self.a)
        self.assertEqual(self.boot(), 0)
        self.assertEqual(self.writes, [])

    def test_only_enrolled_profile_allowed(self):
        for fault in range(1, 6):
            self.assertEqual(self.boot(fault=fault), 0)
            self.assertEqual(self.boot(fault=fault, rescue=True), 0)
        self.blocks[START] = ZERO
        self.assertEqual(self.boot(), 0)
        self.blocks[START] = b'SHNGROOT'.ljust(BLOCK, b'\0')
        for page in (ZERO, header(origin=bytes(32)), header(KIT + b'x'),
                     header()[:80] + ZERO[80:], frame(header()[:80] + b'x')):
            self.blocks[TAIL] = page
            self.assertEqual(self.boot(), 0)
            self.assertEqual(self.boot(rescue=True), 0)
        self.assertEqual(self.writes, [])

    def test_rescue_image_and_slot(self):
        self.assertEqual(self.boot(rescue=True, check=True), 4)
        for args, initrd, expected in (
                (b'', b'', b'unknown'),
                (b'console=x androidboot.slot_suffix=_b ro', b'', b'b'),
                (b'notandroidboot.slot_suffix=_b', b'', b'unknown'),
                (b'androidboot.slot_suffix=_aXX', b'', b'unknown'),
                (b'androidboot.slot=a', b'', b'a'),
                (b'other="foo androidboot.slot_suffix=_b "', b'', b'unknown'),
                (b'', bootconfig(b'# androidboot.slot_suffix=_b \n'), b'unknown'),
                (b'', bootconfig(b'androidboot.slot_suffix = "_b"\n', padding=3), b'b'),
                (b'', bootconfig(b'androidboot.slot_suffix = "_a"\n', checksum=0), b'unknown'),
                (b'androidboot.slot=a', bootconfig(b'androidboot.slot_suffix = "_b"\n'), b'unknown')):
            self.assertEqual(self.boot(rescue=True, args=args, initrd=initrd), 3)
            self.assertEqual(self.host.host_slot(), expected)
        self.assertEqual(self.boot(rescue=True, fault=7), 0)
        self.blocks[TAIL + 4 * 256] = bytes(BLOCK * 2)
        self.assertEqual(self.boot(rescue=True), 0)
        self.assertEqual(self.writes, [])


if __name__ == '__main__':
    unittest.main()
