# SPDX-License-Identifier: BSD-2-Clause-Patent
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import trial_log as log

HERE = Path(__file__).resolve().parent
TOKEN = bytes(range(16))


def log_host(token):
    import rehearse_ram_log as ram
    return r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#define OPD_LOG_FIRST_LBA 49736
#define OPD_RAWDUMP_LAST_LBA 115271
#define OPD_LOG_MAX_SECTORS 2048
#define OPD_WLUN_UFS_DEVICE 208
#define OPD_SECTOR_SIZE 4096U
#define OPD_MAX_XFER_SECS 28U
#define OPD_DMA_DATA_OFF 8192
#define OPD_REG_UTRLDBR 0
#define OPD_REG_HCE 1
#define OPD_REG_HCS 2
#define OPD_REG_MEM_CFG 3
#define OPD_REG_UTRLBAU 4
#define OPD_REG_UTRLBA 5
#define OPD_REG_UTRLRSR 6
#define OPD_HCS_DP 1
#define OPD_DMA_PHYS_BASE 4096
#define OPD_DMA_UTRL_OFF 0
static unsigned registers[]={0,1,1,0,0,4096,1};
#define OPD_RING_SIZE (512*1024)
static bool opd_gpt_verified=true, opd_unixnu_verified=true, opd_utrl_configured=true;
static uint64_t opd_unixnu_first_lba=45801216, opd_unixnu_last_lba=124444415, opd_unixnu_sectors=78643200;
static uint8_t opd_ring[OPD_RING_SIZE];
static uint64_t opd_ring_total;
static uint32_t opd_ufs_hw_lock, busy;
static uint32_t opd_be32(const uint8_t *b) {
    return (uint32_t)b[0]<<24 | (uint32_t)b[1]<<16 | (uint32_t)b[2]<<8 | b[3];
}
static void opd_put_be32(uint8_t *p, uint32_t v) {
    for (int i=3;i>=0;i--,v>>=8) p[i]=(uint8_t)v;
}
""" + ram.POLICY + (HERE/'IcelandTrialLog.h').read_text() + """
static const uint8_t ice_log_token[16]={""" + ','.join(map(str, token)) + r"""};
static uint8_t disk[2*ICE_LOG_SIZE], dma[OPD_DMA_DATA_OFF+ICE_LOG_SIZE];
static uintptr_t opd_dma_va=(uintptr_t)dma;
static int fail;
static uint64_t ice_command_ticks, ice_copy_ticks;
static uint64_t ice_read_ms(uint64_t ticks){return ticks/1000;}
static uint64_t ice_log_millis(void) {return 10;}
static void opd_log_str(const char *p) {
    while (*p) opd_ring[opd_ring_total++ % OPD_RING_SIZE]=*p++;
}
static void opd_hw_release(void){opd_ufs_hw_lock=0;}
static uint32_t opd_rd(unsigned r){return r ? registers[r] : busy;}
static int opd_ufs_read10(uint64_t a,unsigned n,void *p){
    assert(n==28 && (a==49992 || a==50020));
    memcpy(p,disk+(a-49992)*4096,ICE_LOG_SIZE);return 0;
}
static void opd_io_zero(uint8_t *p,size_t n){memset(p,0,n);}
static void opd_io_copy_to(volatile uint8_t *p,const void *s,size_t n){
    assert(p==dma+8192 && n==ICE_LOG_SIZE);
    memcpy((void*)p,s,n);
}
static int opd_ufs_scsi(uint8_t l,const uint8_t *cmd,size_t n,uint32_t d,uint32_t o,uint32_t len){
    assert(ice_log_command(l,cmd,n,d,o,len));
    if (fail) return -1;
    memcpy(disk+(opd_be32(cmd+2)-49992)*4096,dma+8192,len);return 0;
}
""" + (HERE/'IcelandTrialCapture.h').read_text() + r"""
int main(void){
    uint8_t cmd[10]={42,8,0,0,0,0,0,0,28,0};
    opd_put_be32(cmd+2,49992);
    assert(!ice_log_command(0,cmd,10,1,8192,ICE_LOG_SIZE));
    disk[sizeof(disk)-1]=1;
    ice_log_init_locked();
    assert(!ice_log_enabled);
    disk[sizeof(disk)-1]=0;
    ice_log_checked=false;
    ice_log_init_locked();
    assert(ice_log_enabled);
    for(unsigned l=0;l<256;l++)
        assert(ice_log_command(l,cmd,10,1,8192,ICE_LOG_SIZE)==(l==0));
    for(unsigned i=0;i<10;i++) for(unsigned j=1;j<256;j++) {
        cmd[i]^=j;
        assert(!ice_log_command(0,cmd,10,1,8192,ICE_LOG_SIZE));
        cmd[i]^=j;
    }
    assert(!ice_log_command(0,cmd,9,1,8192,ICE_LOG_SIZE));
    assert(!ice_log_command(0,cmd,10,1,8191,ICE_LOG_SIZE));
    assert(!ice_log_command(0,cmd,10,1,8192,ICE_LOG_SIZE-1));
    opd_gpt_verified=false;
    ice_log_save_locked(1);
    opd_gpt_verified=true;
    ++opd_unixnu_first_lba;
    ice_log_save_locked(1);
    --opd_unixnu_first_lba;
    opd_ufs_hw_lock=1;
    ice_log_event(5);
    assert(opd_ufs_hw_lock==1 && !ice_log_seq);
    opd_ufs_hw_lock=0;
    busy=1;
    ice_log_event(5);
    busy=0;
    for(unsigned j=1;j<7;j++){
        registers[j]^=1;
        ice_log_event(5);
        registers[j]^=1;
    }
    assert(!ice_log_seq);
    ice_log_save_locked(1);
    assert(ice_log_seq==1 && !ice_log_command(0,cmd,10,1,8192,ICE_LOG_SIZE));
    ice_log_progress_locked(262143);
    assert(ice_log_seq==1);
    ice_log_progress_locked(1);
    assert(ice_log_seq==2);
    opd_ring_total=OPD_RING_SIZE-4;
    const char *p="panic example";
    while (*p) opd_ring[opd_ring_total++ % OPD_RING_SIZE]=*p++;
    ice_log_event(5);
    ice_log_event(4);
    assert(ice_log_seq==3 && !ice_log_enabled);
    assert(fwrite(disk,1,sizeof(disk),stdout)==sizeof(disk));
    ice_log_enabled=true;fail=1;
    ice_log_save_locked(2);
    assert(!ice_log_enabled && ice_log_seq==3);
    return 0;
}
"""


class Journal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        src = root/'verify.c'
        src.write_text(log_host(TOKEN))
        subprocess.run([shutil.which('cc'), '-std=c11', '-Wall', '-Werror', '-Wextra',
                        '-O2', str(src), '-o', str(root/'check')], check=True)
        cls.capture = subprocess.check_output([str(root/'check')])

    def test_capture(self):
        r = log.latest(self.capture, TOKEN)
        self.assertEqual((r.sequence, r.reason, r.pages), (3, 'panic', 262144))
        self.assertIn(b'panic example', r.text)
        self.assertEqual(len(self.capture), 224*1024)

    def test_torn_newest(self):
        for offset in (0, 31, 32, 333, log.SIZE-1):
            copy = bytearray(self.capture)
            copy[offset] ^= 1
            self.assertEqual(log.latest(bytes(copy), TOKEN).sequence, 2)

    def test_replayed_or_missing(self):
        for data, token in ((self.capture, b'x'*16), (self.capture, bytes(16)),
                            (self.capture[:-1], TOKEN), (bytes(log.SIZE*2), TOKEN),
                            (self.capture[log.SIZE:] + self.capture[:log.SIZE], TOKEN)):
            with self.assertRaises(ValueError):
                log.latest(data, token)

    def test_recovery_roundtrip(self):
        calls = []
        snap = [bytes(log.SIZE * 2)]
        def read(cmd):
            calls.append(cmd)
            if cmd == log.GEOMETRY:
                return log.EXPECTED
            self.assertEqual(cmd, 'dd if=/dev/block/sda11 bs=4096 skip=256 count=56 2>/dev/null')
            return snap[0]
        def bind():
            return read, 'stable'
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d).resolve()/'local'
            log.prepare(bind, folder)
            self.assertEqual(calls.count(log.READ), 2)
            snap[0] = self.capture
            with self.assertRaises(ValueError):
                log.collect(bind, folder)
            self.assertFalse((folder/'capture').exists())
            (folder/'run').write_bytes(TOKEN)
            record = log.collect(bind, folder)
            self.assertEqual(record.reason, 'panic')
            self.assertEqual((folder/'console').read_bytes(), record.text)
            self.assertEqual((folder/'capture').read_bytes(), self.capture)
            with self.assertRaises(FileExistsError):
                log.collect(bind, folder)

    def test_guard_rejects_drift(self):
        for field in (b'/dev/block/sda11', b'397888', b'524288', b'4096', b'_b', b'recovery'):
            def altered(cmd):
                self.assertEqual(cmd, log.GEOMETRY)
                return log.EXPECTED.replace(field, b'bad')
            with self.assertRaises(ValueError):
                log.snapshot(lambda: (altered, 'stable'))
        def read(cmd):
            return log.EXPECTED if cmd == log.GEOMETRY else self.capture
        sessions = iter(['first','different'])
        with self.assertRaises(ValueError):
            log.snapshot(lambda: (read, next(sessions)))
        for data in (self.capture[:-1], bytes(len(self.capture))):
            blocks = iter([self.capture, data])
            def inconsistent(cmd):
                return log.EXPECTED if cmd == log.GEOMETRY else next(blocks)
            with self.assertRaises(ValueError):
                log.snapshot(lambda: (inconsistent, 'stable'))

    @unittest.skipUnless(os.getenv('ICE_PLUS37_TREE'), 'private plus37 tree required')
    def test_diagnostic_build(self):
        import build_trial_log as build
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()
            token = log.backup(base/'mock', bytes(log.SIZE*2))
            tree = Path(os.environ['ICE_PLUS37_TREE'])
            report = build.compile_unit(tree, base/'arm', base/'mock')
            for field in ('authorized', 'board_tested', 'ram_only'):
                self.assertIs(report[field], False)
            original = (tree/build.ram.SOURCE).read_bytes()
            self.assertNotIn(b'ice_log_save_locked', build.ram.transform(original))
            self.assertEqual(build.instrument(original, token),
                             (base/'arm/capture/pe_kprintf.c').read_bytes())
            with self.assertRaises(ValueError):
                build.instrument(original + b' ', token)
            with self.assertRaises(ValueError):
                build.instrument(original, bytes(16))

    def test_backup(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d).resolve()/'private'
            with self.assertRaises(ValueError):
                log.backup(base, self.capture)
            self.assertFalse(base.exists())
            raw = bytes(log.SIZE*2)
            record = log.backup(base, raw)
            self.assertEqual(log.binding(base), record)
            self.assertEqual(os.stat(base).st_mode & 0o777, 0o700)
            with self.assertRaises(FileExistsError):
                log.backup(base, raw)
            (base/'before').write_bytes(self.capture)
            with self.assertRaises(ValueError):
                log.binding(base)


if __name__ == '__main__':
    unittest.main()
