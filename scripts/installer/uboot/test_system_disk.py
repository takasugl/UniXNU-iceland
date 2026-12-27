# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Only temporary build copies and synthetic pages. No hardware or disk image."""
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[2]
BASE = '70beb9b98d28d0c359ca79ee9952259f8fc94ab1'
CORE = Path(os.environ.get('UNIXNU_ROOT', BOARD.parent / 'UniXNU'))
PAGES = 299 << 18
XNU = Path('patches/xnu-12377')


def fixture():
    """The sparse nonzero pages in Erhai's system_disk.gpt(299 GiB) and two test NXSBs."""
    seed = struct.pack('<8sIIQQ', b'DBRDISK1', 1, 4096, PAGES * 4096, 0)
    digest = hashlib.sha256(b'SHNGSEED2' + seed[16:24]).digest()
    header = bytearray(4096)
    struct.pack_into('<8sIIQ32sI', header, 0, b'SHNGDATA', 1, 64, PAGES, digest, 1)
    struct.pack_into('<I', header, 60, zlib.crc32(header[:60]))
    struct.pack_into('<8sIIQ', header, 64, b'SHNGEXT1', 5, 0, 5)
    struct.pack_into('<I', header, 124, zlib.crc32(header[:60] + header[64:124]))
    names = uuid.UUID('6a1b2c3d-4e5f-4061-8a72-93b4c5d6e7f8')
    entries = bytearray(16384)
    nx = []
    for i, (name, kind, first, end) in enumerate((
            ('iBootSystemContainer', '69646961-6700', 256, 262400),
            ('Container', '7c3457ef-0000', 262400, PAGES - 256))):
        guid = uuid.UUID(f'{kind}-11aa-aa11-00306543ecac')
        struct.pack_into('<16s16sQQQ72s', entries, 128*i, guid.bytes_le, uuid.uuid5(names, name).bytes_le,
                         first*8, end*8 - 1, 0, name.encode('utf-16le'))
        data = bytearray(4096)
        struct.pack_into('<QQII4sIQ', data, 8, 1, 1, 0x80000001, 0, b'NXSB', 4096, end-first)
        mod = 0xffffffff
        words = struct.unpack_from('<1022I', data, 8)
        a = mod - (sum(words) + sum((1022-j) * v for j, v in enumerate(words))) % mod
        struct.pack_into('<II', data, 0, a, mod - (sum(words) + a) % mod)
        nx.append(data)

    def gpt(at, other, table):
        part = bytearray(512)
        struct.pack_into('<8sIIIIQQQQ16sQIII', part, 0, b'EFI PART', 65536, 92, 0, 0, at, other, 34,
                         PAGES*8-34, uuid.uuid5(names, 'disk').bytes_le, table, 128, 128, zlib.crc32(entries))
        struct.pack_into('<I', part, 16, zlib.crc32(part[:92]))
        return part

    mbr = bytearray(512)
    struct.pack_into('<8BII', mbr, 446, 0, 0, 2, 0, 238, 255, 255, 255, 1, PAGES*8-1)
    mbr[510:] = b'\x55\xaa'
    first = mbr + gpt(1, PAGES*8-1, 2) + entries[:3072]
    backup = bytes(3584) + entries[:512] + bytes(3584) + gpt(PAGES*8-1, 1, PAGES*8-33)
    return seed + header + first + backup + b''.join(nx)


def patched(directory):
    root = Path(directory)
    for name in ('package/IcelandSourceStorage.cpp', 'package/IcelandUfs.cpp', 'package/IcelandUfsApi.h',
                 'package/build-iceland-source-storage.py', str(XNU / 'series')):
        path = root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(subprocess.check_output(['git', 'show', BASE + ':' + name], cwd=BOARD))
    subprocess.run(['git', 'apply', '--whitespace=error', HERE / 'system-disk.patch'], check=True, cwd=root)
    shutil.copyfile(HERE / 'IcelandSystemDisk.h', root / 'package/IcelandSystemDisk.h')
    shutil.copyfile(HERE / 'iceland-system-ufs.patch', root / XNU / 'iceland-system-ufs.patch')
    return root


class SystemDiskTests(unittest.TestCase):
    def test_ufs_allowed_ranges(self):
        """Compile the final SCSI write filter itself with mock GPT state."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        patch = (HERE / 'iceland-system-ufs.patch').read_text()
        lines = '\n'.join(s[1:] for s in patch.splitlines() if s.startswith('+'))
        start = lines.index('#define OPD_SYSTEM_PAYLOAD')
        end = lines.index('\n}', lines.index('opd_write_lba_allowed(', start)) + 2
        (root / 'span.c').write_text('''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#define OPD_MAX_XFER_SECS 28U
#define OPD_LOG_FIRST_LBA 49736ULL
#define OPD_LOG_MAX_SECTORS 2048ULL
static uint64_t opd_unixnu_first_lba = 45801216ULL, opd_unixnu_last_lba = 124444415ULL;
static uint64_t opd_unixnu_sectors = 78643200ULL, opd_unixnu_data_min_lba;
static bool opd_gpt_verified, opd_unixnu_verified;
''' + lines[start:end] + '''
int main(void) {
    const uint64_t first = opd_unixnu_first_lba;
    assert(!opd_system_span(0, 1, false));
    assert(!opd_write_lba_allowed(49736, 1));
    opd_gpt_verified = true;
    assert(opd_write_lba_allowed(49736, 1));
    assert(opd_write_lba_allowed(51783, 1));
    assert(!opd_write_lba_allowed(51783, 2));
    assert(!opd_write_lba_allowed(UINT64_MAX, 1));
    opd_unixnu_verified = true;
    assert(opd_system_span(0, 1, false));
    assert(opd_system_span(78383448, 1, false));
    assert(!opd_system_span(78383448, 2, false));
    assert(!opd_system_span(UINT64_MAX, 1, false));
    assert(!opd_write_lba_allowed(first+1, 1));
    opd_unixnu_data_min_lba = first+1;
    assert(!opd_write_lba_allowed(first-1, 1));
    assert(!opd_write_lba_allowed(first, 1));
    assert(opd_write_lba_allowed(first+1, 1));
    assert(opd_write_lba_allowed(first+2392, 1));
    assert(!opd_write_lba_allowed(first+1, 2));
    assert(!opd_write_lba_allowed(first+2392, 2));
    assert(!opd_write_lba_allowed(first+2393, 1));
    assert(!opd_write_lba_allowed(first+2648, 2));
    assert(opd_write_lba_allowed(first+2649, 1));
    assert(opd_write_lba_allowed(first+2649, 28));
    assert(!opd_write_lba_allowed(first+2649, 0));
    assert(!opd_write_lba_allowed(first+2649, 29));
    assert(opd_write_lba_allowed(first+78383192, 1));
    assert(!opd_write_lba_allowed(first+78383192, 2));
    assert(!opd_write_lba_allowed(first+78383193, 1));
    assert(!opd_write_lba_allowed(first+78383449, 1));
    assert(!opd_write_lba_allowed(opd_unixnu_last_lba, 1));
    assert(!opd_system_span(2649, UINT32_MAX, true));
    assert(!opd_system_span(UINT64_MAX, 1, true));
    --opd_unixnu_sectors;
    assert(!opd_write_lba_allowed(first+2649, 1));
    assert(!opd_system_span(0, 1, false));
    return 0;
}
''')
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        'span.c', '-o', 'test'], cwd=root, check=True)
        subprocess.run([root / 'test'], cwd=root, check=True, timeout=30)

    def test_real_overlay_and_direct_io(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / 'input').write_bytes(fixture())
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-fno-exceptions', '-fno-rtti', '-I', CORE / 'drivers/RamBlock',
                        HERE / 'test_system_disk.cpp', '-o', root / 'test'], cwd=root, check=True)
        for args in ([], ['runtime'], ['power']):
            with self.subTest(scenario=args[0] if args else 'direct'):
                subprocess.run([root / 'test', *args], cwd=root, check=True, timeout=30)

    def test_patch_against_release(self):
        root = patched(self.enterContext(tempfile.TemporaryDirectory()))
        driver = (root / 'package/IcelandSourceStorage.cpp').read_text()
        self.assertNotIn('iceland_create_ufs_window(', driver)
        self.assertNotIn('SHNGROOT', driver)
        self.assertIn('opd_ufs_enable_system_store()', driver)
        self.assertEqual((root / XNU / 'series').read_text().splitlines()[-1], 'iceland-system-ufs.patch')
        # Stage the pinned source exactly as the archive builder does.
        import runpy
        module = runpy.run_path(str(root / 'package/build-iceland-source-storage.py'))
        path = CORE / 'drivers/RamBlock/NativeRamBlock.cpp'
        original = path.read_bytes()
        staged = module['stage_system_disk'](path, root)
        source = staged.read_text()
        self.assertEqual(original, path.read_bytes())
        self.assertIn('overlayBits, false)', source)
        self.assertNotIn('overlayBits, discardRequested()', source)
        self.assertLess(source.index('iceland_system_resume('), source.index('  online = true;'))
        self.assertLess(source.index('  online = true;'), source.index('  registerService();'))
        self.assertIn('reportBlockSize(UInt64 *value) override { *value = 512;', source)
        with self.assertRaises(SystemExit):
            module['stage_system_disk'](staged, root)


if __name__ == '__main__':
    unittest.main()
