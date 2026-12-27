# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host test of the actual patched DXE functions with synthetic RAM and EFI services."""
import ctypes as ct
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import uefi_flags

import iceland_esp
import iceland_firstboot as fb
import test_iceland_firstboot as fixtures
from test_iceland_esp import inputs

PATCH = HERE / 'iceland-uefi-adt.patch'
BOARD = Path('Platforms/OnePlus/icelandPkg')
DRIVER = BOARD / 'Drivers/IcelandBootMemoryDxe/IcelandBootMemoryDxe.c'
DSC = BOARD / 'iceland.dsc'
UEFI = HERE.parents[3] / 'uefi-iceland'
CHIP, SEED = 'ICELAND_FIRST_CHIP_OFFSET', 'ICELAND_FIRST_SEED_OFFSET'


def synthetic(**options):
    return fixtures.payload(b'kernel', b'packed', **options)[fb.SHIM + fb.UEFI:]


def dxe_source():
    # The C hunk contains both functions and all surrounding preprocessor
    # guards. Run it even in CI without the separate UEFI working tree.
    body = PATCH.read_text().split('+++ b/' + str(DRIVER) + '\n', 1)[1].split('diff --git', 1)[0]
    lines = (line[1:] for line in body.splitlines() if line[:1] in ('+', ' ', ''))
    source = '\n'.join(lines) + '\n'
    start = source.index('#if defined (ICELAND_INITRD_PROBE)')
    end = source.index('#endif', source.index('return PublishRamDisk (Payload, ICELAND_SHIM_BOOT_BYTES);'))
    return source[start:end] + '#endif\n'


MOCK = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>
#define STATIC static
#define STATIC_ASSERT _Static_assert
#define IN
#define OUT
#define CONST const
#define VOID void
typedef int EFI_STATUS;
typedef unsigned char UINT8;
typedef char CHAR8;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef uintptr_t UINTN;
#define EFI_ERROR(status) ((status) != 0)
enum { EFI_SUCCESS = 0, EFI_CRC_ERROR = 1, EFI_COMPROMISED_DATA = 2, EFI_NO_MAPPING = 3 };
enum { EFI_MEMORY_RP = 1, EFI_MEMORY_RO = 2, EfiGcdMemoryTypeSystemMemory = 5 };
typedef struct { UINT64 Base, End; } RANGE;
typedef struct { UINT64 BaseAddress, Length, GcdMemoryType, Attributes; } EFI_GCD_MEMORY_SPACE_DESCRIPTOR;
#define RAM_BLOCK_SIZE 512
#define SHIM_SMALL_PAYLOAD_SIZE (56U << 20)
#define SHIM_LARGE_PAYLOAD_SIZE (200U << 20)
#define SHIM_LARGE_PAYLOAD_BASE ((UINTN)disk)
#define SHIM_PAYLOAD_BASE 0
#define CompareMem memcmp
#define CopyMem memcpy
#define ZeroMem(dst, len) memset((dst), 0, (len))
#define IsZeroBuffer(ptr, len) (!memcmp((ptr), (UINT8[256]){0}, (len)))
#define ReadUnaligned32(ptr) ((UINT32)(ptr)[0] | ((UINT32)(ptr)[1] << 8) | \
                              ((UINT32)(ptr)[2] << 16) | ((UINT32)(ptr)[3] << 24))
static UINT8 *disk;
static int fault, published, crcCalls;
static EFI_STATUS descriptor(UINT64 at, EFI_GCD_MEMORY_SPACE_DESCRIPTOR *d) {
    *d = (EFI_GCD_MEMORY_SPACE_DESCRIPTOR){at, ICELAND_SHIM_BOOT_BYTES,
        EfiGcdMemoryTypeSystemMemory, fault == 1 ? EFI_MEMORY_RP : fault == 2 ? EFI_MEMORY_RO : 0};
    return 0;
}
static EFI_STATUS calculate(VOID *p, UINTN n, UINT32 *out) {
    ++crcCalls;
    if (fault == 3 || p != disk || n != ICELAND_SHIM_BOOT_BYTES) return 4;
    *out = (UINT32)crc32(0, p, (unsigned)n);
    return 0;
}
static EFI_STATUS PublishRamDisk(VOID *p, UINTN n) {
    if (p == disk && n == ICELAND_SHIM_BOOT_BYTES) ++published;
    return fault == 4 ? 5 : 0;
}
static struct { EFI_STATUS (*GetMemorySpaceDescriptor)(UINT64, EFI_GCD_MEMORY_SPACE_DESCRIPTOR *); }
    services = {descriptor}, *gDS = &services;
static struct { EFI_STATUS (*CalculateCrc32)(VOID *, UINTN, UINT32 *); } boot = {calculate}, *gBS = &boot;
"""

RUN = """
int run(UINT8 *p, int failure) {
    disk = p;
    fault = failure;
    crcCalls = published = 0;
    int status = PublishShimPayload();
    return status + 10 * crcCalls + 100 * published;
}
"""


class UefiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.code = cls.work / 'test.c'
        cls.code.write_text(MOCK + dxe_source() + RUN)
        esp = iceland_esp.build_esp(inputs())
        cls.flags = uefi_flags.defines(esp)
        cls.chip, cls.seed = int(cls.flags[CHIP]), int(cls.flags[SEED])
        cls.disk = bytearray(esp)
        cls.legacy = cls.compile('old', {k: v for k, v in cls.flags.items() if k.startswith('ICELAND_SHIM_')})
        cls.first = cls.compile('first', cls.flags)

    @classmethod
    def compile(cls, name, flags, *, invalid=False):
        lib = cls.work / (name + '.so')
        result = subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                                 '-O2', '-fPIC', '-shared', *(f'-D{k}={v}' for k, v in flags.items()),
                                 cls.code, '-lz', '-o', lib], check=False, capture_output=True)
        if invalid:
            return result.returncode
        if result.returncode:
            raise AssertionError(result.stderr.decode())
        obj = ct.CDLL(str(lib))
        obj.run.argtypes = [ct.c_void_p, ct.c_int]
        return obj

    def setUp(self):
        self.disk[self.chip:self.chip + 8] = b'testchip'
        self.disk[self.seed:self.seed + 256] = bytes(range(256))

    def check(self, library, expected, fault=0):
        old = hashlib.sha256(self.disk).digest()
        address = ct.c_uint8.from_buffer(self.disk)
        self.assertEqual(library.run(ct.byref(address), fault), expected)
        self.assertEqual(hashlib.sha256(self.disk).digest(), old)

    def test_personalized_and_legacy_crc(self):
        self.check(self.first, 110)
        self.check(self.legacy, 11)
        self.disk[self.chip:self.chip + 8] = bytes(8)
        self.check(self.first, 2)
        self.disk[self.seed:self.seed + 256] = bytes(256)
        self.check(self.first, 2)
        self.check(self.legacy, 110)
        self.assertEqual(self.flags['ICELAND_SHIM_BOOT_CRC32'], f'{zlib.crc32(self.disk):#010x}')
        self.disk[self.chip] = 1
        self.check(self.first, 2)

    def test_crc_failures_mapping_and_publication_preserve_all_bytes(self):
        for fault, expected in ((1, 3), (2, 3), (3, 14), (4, 115)):
            self.check(self.first, expected, fault)
        # Adjacent fields in this fixture. The next byte after the seed is
        # already part of the chip property header, checked separately below.
        for pos in (0, min(self.chip, self.seed) - 37, max(self.chip + 8, self.seed + 256), -1):
            self.disk[pos] ^= 128
            try:
                self.check(self.first, 11)
            finally:
                self.disk[pos] ^= 128
        for field in (self.chip, self.seed):
            for index in (-36, -5, -4):
                self.disk[field + index] ^= 1
                try:
                    self.check(self.first, 2)
                finally:
                    self.disk[field + index] ^= 1

    def test_bad_fixed_offsets_do_not_compile(self):
        for overrides in ({CHIP: '0'}, {SEED: str(fb.ESP - 255)}, {CHIP: str(self.seed + 256)},
                          {CHIP: str(self.seed)}, {'ICELAND_SHIM_BOOT_BYTES': '4096'}):
            self.assertNotEqual(self.compile('bad', {**self.flags, **overrides}, invalid=True), 0)

    def test_generated_defines_and_invalid_templates(self):
        self.assertEqual(self.flags['ICELAND_FIRST_ADT'], 'TRUE')
        self.assertEqual(self.flags['ICELAND_SHIM_BOOT_BYTES'], str(fb.ESP))
        with patch.object(fb, 'ESP', fixtures.ESP):
            for data in (synthetic(), synthetic(dirty=True), synthetic(args='data-reset=1'), bytes(1),
                         synthetic(adt=fixtures.blank_adt()[:-1] + b's'),
                         synthetic(adt=fixtures.blank_adt() + bytes(4))):
                with self.assertRaises(ValueError):
                    uefi_flags.defines(data)

    def test_cli_refuses_unverified_file(self):
        result = subprocess.run([sys.executable, '-B', HERE / 'uefi_flags.py', self.code],
                                check=False, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'')
        self.assertIn(b'bad length', result.stderr)

    @unittest.skipUnless((UEFI / DRIVER).exists(), 'requires accompanying Iceland shim UEFI source')
    def test_patch_applies_to_local_source_copy(self):
        root = self.work / 'copy'
        for name in (DSC, DRIVER):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes((UEFI / name).read_bytes())
        subprocess.run(['git', 'apply', '--whitespace=error', PATCH], check=True, cwd=root)
        self.assertIn(dxe_source(), (root / DRIVER).read_text())
        self.assertIn('!ifdef $(ICELAND_FIRST_ADT)', (root / DSC).read_text())
        for key in self.flags:
            self.assertIn('-D' + key, (root / DSC).read_text())


if __name__ == '__main__':
    unittest.main()
