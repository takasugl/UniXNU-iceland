#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Both real C launch paths, mock block callbacks and a synthetic ESP in memory."""

import ctypes as ct
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

if __package__:
    from . import test_maint as h
else:
    import test_maint as h

HERE = Path(__file__).resolve().parent
ESP = 288 + 3 * h.MIB
PAGE = h.TAIL + 3 * 256
BOOT = 379830 + 256
UID = b'unit-id!'
SEED = bytes(range(256))
IMAGE = h.frame(b'ICEADT01' + UID + SEED)
CHIP = struct.pack('<32sI8x', b'unique-chip-id', 8)
RANDOM = struct.pack('<32sI256x', b'random-seed', 256)
# Deliberately unaligned and separated by several MiB.
A, B = ESP + 1111111, ESP + 153 * h.MIB + 17

SHIM = r"""
#define ICE_FIRST_ADT 1
#include "host_maint.c"
static struct blk_desc boot_disk = {CHAIN_PAGE};
static int find_with_boot(const char *bus, const char *name,
                          struct blk_desc **dev, struct disk_partition *part)
{
    if (strcmp(name, "boot_b"))
        return chain_find_part(bus, name, dev, part);
    part->start = 379830;
    part->size = 24576;
    *dev = &boot_disk;
    return 0;
}
static ulong read_with_boot(struct blk_desc *dev, u64 block, ulong n, void *buf)
{
    if (dev == &boot_disk && block >= 379830 && block + n <= 379830 + 24576)
        return io(0, block, n, buf);
    return blk_dread(dev, block, n, buf);
}
#define chain_find_part find_with_boot
#define blk_dread read_with_boot
static ulong ICELAND_PACKED;
static u8 packed_sha[32], raw_sha[32];
#define ICELAND_RAW ICE_RAW
#include "embedded.inc"

int embedded(ulong (*transfer)(int, u64, ulong, void *), int check, int fault,
             ulong length, const u8 *packed, const u8 *raw)
{
    char *argv[] = {"iceland_chain", "check", NULL};
    io = transfer;
    failure = fault;
    launched = 0;
    last_slot = 5;
    ICELAND_PACKED = length;
    memcpy(packed_sha, packed, 32);
    memcpy(raw_sha, raw, 32);
    if (setjmp(booted))
        return launched;
    return iceland_chain(NULL, 0, 1 + check, argv) == CMD_RET_SUCCESS ? 4 : 0;
}
int fields(u8 *p, ulong n, const u8 *data, int check)
{
    return ice_adt_fields(p, n, data, check);
}
const u8 *result(void) { return dst_area; }
"""


class AdtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        chain = (HERE / 'iceland_chain.inc').read_text()
        (directory / 'embedded.inc').write_text(chain[chain.index('static int iceland_chain('):])
        wrapper, lib = directory / 'host.c', directory / 'test.so'
        wrapper.write_text(SHIM)
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-parameter', '-shared', '-fPIC', '-I', HERE, wrapper, '-lz',
                        *([] if sys.platform == 'darwin' else ['-lcrypto']), '-o', lib], check=True)
        cls.host = ct.CDLL(str(lib))
        cls.host.host_run.argtypes = [h.IO, ct.c_int, ct.c_int, ct.c_int, ct.c_char_p,
                                      ct.c_char_p, ct.c_char_p, ct.c_ulong]
        cls.host.embedded.argtypes = [h.IO, ct.c_int, ct.c_int, ct.c_ulong, ct.c_char_p, ct.c_char_p]
        cls.host.fields.argtypes = [ct.c_void_p, ct.c_ulong, ct.c_char_p, ct.c_int]
        cls.host.result.restype = ct.c_void_p
        original = h.fake_boot(1)
        raw = bytearray(zlib.decompress(original[h.BLOCK:], 31))
        raw[A:A + len(CHIP)] = CHIP
        raw[B:B + len(RANDOM)] = RANDOM
        # Attribute-like strings in BootShim and firmware do not count.
        raw[128:128 + len(CHIP)] = CHIP
        raw[1024:1024 + len(RANDOM)] = RANDOM
        cls.raw_hash = h.sha(raw)
        cls.packed = zlib.compress(raw, 1, wbits=31)
        head = bytearray(original[:h.BLOCK])
        struct.pack_into('<I', head, 8, len(cls.packed))
        cls.image = bytes(head) + cls.packed + bytes(h.BLOCK + (-len(cls.packed) % h.BLOCK))
        raw[A + 36:A + len(CHIP)] = UID
        raw[B + 36:B + len(RANDOM)] = SEED
        cls.expected_hash = h.sha(raw)

    def setUp(self):
        self.writes, self.unexpected, self.io_fault = [], [], ''
        entry = h.record(1, self.image)
        trial = h.selector(1, h.STOCK, entry, True)
        self.blocks = {h.START: b'SHNGROOT'.ljust(h.BLOCK, b'\0'), h.TAIL: h.header(),
                       h.TAIL + 1: trial, h.TAIL + 2: h.ZERO, h.TAIL + 3: trial,
                       h.TAIL + 512: h.authorization(entry), PAGE: IMAGE,
                       h.TAIL + 200 * 256: self.image, BOOT: self.packed + bytes(-len(self.packed) % h.BLOCK)}
        self.reads = 0

    def transfer(self, write, lba, count, buf):
        if lba == PAGE:
            self.reads += 1
            if self.io_fault == 'page':
                return 0
        return h.MaintTests.transfer(self, write, lba, count, buf)

    def embedded(self, *, check=False, fault=0, raw=None):
        return self.host.embedded(h.IO(self.transfer), check, fault, len(self.packed),
                                  h.sha(self.packed), raw or self.raw_hash)

    def launch(self, check=False):
        return self.host.host_run(h.IO(self.transfer), 0, check, 0, h.sha(h.KIT), b'', b'', 0)

    def assert_payload(self, expected):
        view = (ct.c_ubyte * (ESP + 200 * h.MIB)).from_address(self.host.result())
        self.assertEqual(h.sha(view), expected)
        self.assertEqual(self.blocks[PAGE], IMAGE)
        self.assertFalse(self.unexpected)

    def test_both_chains_patch_only_in_ram_and_check_is_nonmutating(self):
        self.assertEqual(self.embedded(check=True), 4)
        self.assert_payload(self.raw_hash)
        self.assertEqual(self.embedded(), 5)
        self.assert_payload(self.expected_hash)
        self.assertEqual(self.launch(check=True), 4)
        self.assert_payload(self.raw_hash)
        self.assertFalse(self.writes)
        self.assertEqual(self.launch(), 1)
        self.assert_payload(self.expected_hash)
        self.assertEqual(self.writes, [(h.TAIL + 3, 1)])
        self.assertEqual(self.reads, 4)

    def test_invalid_page_never_consumes_trial(self):
        for bad in (h.ZERO, h.frame(b'ICEADT02' + UID + SEED), h.frame(b'ICEADT01' + bytes(8) + SEED),
                    h.frame(b'ICEADT01' + UID), h.frame(IMAGE[:272] + b'x'), IMAGE[:-32] + bytes(32)):
            self.blocks[PAGE] = bad
            self.assertEqual(self.launch(), 0)
        self.io_fault = 'page'
        self.assertEqual(self.embedded(), 0)
        self.assertFalse(self.writes)
        self.assertFalse(self.unexpected)

    def test_no_page_read_before_verification(self):
        for failure in (1, 2, 3, 4, 5, 6):
            self.assertEqual(self.embedded(fault=failure), 0)
        self.assertEqual(self.embedded(raw=bytes(32)), 0)
        self.assertEqual(self.reads, 0)
        self.assertFalse(self.writes)

    def test_search_unaligned_at_both_edges_and_never_partial_patch(self):
        def check(data, expected):
            buf = ct.create_string_buffer(data)
            self.assertEqual(self.host.fields(buf, len(data), IMAGE, 0), int(expected is not None))
            self.assertEqual(buf.raw, (data if expected is None else expected) + b'\0')

        for n in range(32):
            prefix = b'runiqueseed-chip-id' * n
            check(prefix + RANDOM + CHIP, prefix + RANDOM[:36] + SEED + CHIP[:36] + UID)
            check(CHIP + prefix + RANDOM, CHIP[:36] + UID + prefix + RANDOM[:36] + SEED)
        for bad in (b'', CHIP, RANDOM, CHIP + CHIP + RANDOM, CHIP + RANDOM + RANDOM,
                    CHIP + RANDOM + CHIP[:32], RANDOM + CHIP[:35], RANDOM + CHIP[:-1],
                    CHIP + RANDOM[:-1], CHIP + RANDOM[:-1] + b'x', CHIP[:-1] + b'x' + RANDOM,
                    CHIP[:32] + struct.pack('<I', 7) + CHIP[36:] + RANDOM,
                    RANDOM[:32] + struct.pack('<I', 0xffffffff) + RANDOM[36:] + CHIP,
                    CHIP[:31] + b'x' + CHIP[32:] + RANDOM):
            check(bad, None)


if __name__ == '__main__':
    unittest.main()
