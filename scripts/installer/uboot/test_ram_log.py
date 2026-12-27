# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic host tests. Set ICE_PLUS37_TREE for a private arm64e recompile."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import rehearse_ram_log as ram


# Test the actual C filters with ordinary memory, no controller or driver.
HOST = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#define OPD_WLUN_UFS_DEVICE 0xd0
#define OPD_SECTOR_SIZE 4096
#define OPD_DMA_DATA_OFF 8192
#define OPD_MAX_XFER_SECS 28
static char log_bytes[70000];
static size_t written;
static void opd2513_log_putc(char c) {
    assert(written < sizeof(log_bytes));
    log_bytes[written++] = c;
}
static void opd_log_str(const char *s) { if (s) while (*s) opd2513_log_putc(*s++); }
'''
EXERCISE = r'''
int main(void) {
    uint8_t ready[6] = {0}, wake[6] = {27,0,0,0,16,0};
    uint8_t cap[16] = {158,16,0,0,0,0,0,0,0,0,0,0,0,32,0,0};
    uint8_t rd[10] = {40,0,1,2,3,4,0,0,1,0};
    assert(ice_diag_command(0, ready, 6, 0, 0, 0));
    assert(ice_diag_command(208, wake, 6, 0, 0, 0));
    assert(ice_diag_command(0, cap, 16, 2, 8192, 32));
    assert(!ice_diag_command(0, NULL, 10, 2, 8192, 4096));
    for (unsigned n=0; n<256; n++) {
        rd[0] = n;
        for (unsigned dir=0; dir<=3; dir++) {
            assert(ice_diag_command(0, rd, 10, dir, 8192, 4096) == (n == 40 && dir == 2));
            assert(!ice_diag_command(4, rd, 10, dir, 0, 0));
            assert(!ice_diag_command(4, rd, 10, 1, 8192, 4096));
        }
    }
    rd[0] = 40;
    for (unsigned lun=0; lun<=8; lun++) for (unsigned count=0; count<32; count++) {
        rd[8] = count;
        assert(ice_diag_command(lun, rd, 10, 2, 8192, count*4096) ==
               (lun <= 7 && count >= 1 && count <= 28));
        assert(!ice_diag_command(lun, rd, 10, 2, 8192, 1+count*4096));
        assert(!ice_diag_command(lun, rd, 9, 2, 8192, count*4096));
        assert(!ice_diag_command(lun, rd, 10, 2, 0, count*4096));
    }
    for (unsigned n=0; n<16; n++) {
        cap[n] ^= 1;
        assert(!ice_diag_command(0, cap, 16, 2, 8192, 32));
        cap[n] ^= 1;
    }
    for (unsigned n=0; n<6; n++) {
        wake[n] ^= 1;
        ready[n] ^= 1;
        assert(!ice_diag_command(208, wake, 6, 0, 0, 0));
        assert(!ice_diag_command(0, ready, 6, 0, 0, 0));
        wake[n] ^= 1;
        ready[n] ^= 1;
    }
    char panic[65537];
    memset(panic, 'p', sizeof(panic));
    panic[6] = 0;
    ice_diag_ram("panic", panic, sizeof(panic));
    const char prefix[] = "\n[RAM] panic\n";
    assert(written == sizeof(prefix)-1 + 65536 && !memcmp(log_bytes, prefix, sizeof(prefix)-1));
    assert(!memcmp(log_bytes + sizeof(prefix)-1, panic, 65536));
    written = 0;
    ice_diag_ram("heartbeat", NULL, 999);
    assert(written == strlen("\n[RAM] heartbeat\n"));
    return 0;
}
'''


class RamLog(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_host_commands_and_panic(self):
        src = self.root/'policy.c'
        src.write_text(HOST + ram.POLICY + ram.RAM + EXERCISE)
        cc = shutil.which('cc')
        self.assertIsNotNone(cc)
        ram._run(self.root, [cc, '-std=c11', '-Wall', '-Wextra', '-Werror', src, '-o', 'check'])
        ram._run(self.root, ['./check'])

    def test_unknown_build(self):
        with self.assertRaises(ValueError):
            ram.transform(b'trial')
        with self.assertRaises(ValueError):
            ram.arguments(self.root, b'{}')

    def test_reject_tree_and_repository_outputs(self):
        tree = self.root/'tree'
        tree.mkdir()
        (self.root/'.git').mkdir()
        for folder in (tree/'bad', self.root/'bad', self.root/'.git'/'bad'):
            with self.assertRaisesRegex(ValueError, 'new private output'):
                ram.build(tree, folder)
            self.assertFalse(folder.exists())

    def test_strict_return_instructions(self):
        names = ('unixnu_write', 'unixnu_sync', 'bootb_write', 'bootb_sync')
        bodies = ['00000000 <_opd_ufs_' + n + '>:\n 0: bti c\n 4: mov w0, #-0x1 ; =-1\n 8: ret\n' for n in names]
        text = '\n'.join(bodies)
        ram.check_denials(text)
        for body in bodies:
            for bad in ('', body + '\n' + body, body.replace('#-0x1', '#0x0'),
                        body.replace('ret', 'bl _write\n c: ret'), body.replace('bti c', 'nop')):
                with self.assertRaises(ValueError):
                    ram.check_denials(text.replace(body, bad))

    def test_all_eight_sites_have_only_ram_sink(self):
        names = ('ufs_early_init', 'ufs_checkpoint', 'ufs_heartbeat_flush', 'psci_reset_now',
                 'bsd_checkpoint', 'ufs_flush_panic', 'ufs_early_panic', 'ufs_panic_screen_flush')
        labels = ['opd2513_' + name for name in names] + ['ice_diag_ram', 'opd_ufs_bootb_write']
        listing = '\n'.join(f'{i:014x}00 (__TEXT,__text) external _{name}' for i, name in enumerate(labels))
        calls = [f'{i:014x}04 ARM64_RELOC_BRANCH26 _ice_diag_ram' for i in range(8)]
        data = [f'{0x800+4*i:016x} ARM64_RELOC_{kind} _opd_ring{suffix}'
                for i, (kind, suffix) in enumerate((('PAGE21', ''), ('PAGEOFF12', ''),
                                                    ('PAGE21', '_total'), ('PAGEOFF12', '_total')))]
        header = 'RELOCATION RECORDS FOR [__text]:\nOFFSET TYPE VALUE\n'
        table = header + '\n'.join(calls + data) + '\n'
        ram.check_routes(listing, table)
        for row in calls + data:
            for bad in (table.replace(row + '\n', ''), table + row + '\n'):
                with self.assertRaises(ValueError):
                    ram.check_routes(listing, bad)
        for offset in (12, 0x830, 0x904):
            with self.assertRaises(ValueError):
                ram.check_routes(listing, table + f'{offset:016x} ARM64_RELOC_BRANCH26 _opd_ufs_scsi\n')

    @unittest.skipUnless(os.getenv('ICE_PLUS37_TREE'), 'private plus37 tree required')
    def test_real_build(self):
        tree = Path(os.environ['ICE_PLUS37_TREE'])
        work = self.root/'arm64e'
        report = ram.build(tree, work)
        self.assertEqual(len(report['ram_routes']), 8)
        self.assertEqual(len(report['denied']), 4)
        for flag in ('entire_image_read_only_verified', 'device_tested', 'boot_authorized', 'full_kernel_linked'):
            self.assertIs(report[flag], False)
        self.assertEqual(report['object_sha256'], ram.sha((work/'trial'/ram.OBJECT.name).read_bytes()))
        before = (work/'original'/ram.SOURCE.name).read_text()
        after = (work/'trial'/ram.SOURCE.name).read_text()
        for snippet in ('boot_progress_putc(c);', 'opd_guardian_ping();', 'opd_guardian_disarm();',
                        'opd_psci_reset();', 'uart_putc(c);', 'opd_el1_pac_probe();'):
            self.assertIn(snippet, after)
            self.assertLessEqual(after.count(snippet), before.count(snippet))
        for snippet in ('opd_ufs_flush(', 'opd_ufs_write10_', 'OPD2513LOG01', 'sync10', 'dir == 1'):
            self.assertNotIn(snippet, after)
        with self.assertRaises(FileExistsError):
            ram.build(tree, work)


if __name__ == '__main__':
    unittest.main()
