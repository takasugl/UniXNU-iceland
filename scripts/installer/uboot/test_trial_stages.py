# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Diagnostic stage records must survive gaps between UFS reads."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import build_live_trial as trial
import test_frozen_boot as fixtures
from test_trial_log import log_host, TOKEN
import trial_log as log


class Stages(unittest.TestCase):
    def test_journal_events(self):
        source = log_host(TOKEN).split('    ice_log_progress_locked(262143);')[0] + r"""
    ice_command_ticks=7008;
    ice_copy_ticks=12999;
    ice_log_progress_locked(262144);
    assert(ice_log_seq==2);
    iceland_trial_stage(4);
    iceland_trial_stage(2);
    iceland_trial_stage(46);
    assert(ice_log_seq==2 && ice_log_enabled);
    opd_ufs_hw_lock=1;
    iceland_trial_stage(8);
    assert(ice_log_seq==2 && opd_ufs_hw_lock==1);
    opd_ufs_hw_lock=0;
    unsigned events[]={8,9,10,3,16,17,18,19,20,21,24,25,26,22,23,11,12,13,14,15};
    for (unsigned i=0;i<20;i++) {
        iceland_trial_stage(events[i]);
        iceland_trial_stage(events[i]);
        assert(ice_log_seq==3+i && ice_log_enabled);
        assert(fwrite(disk,1,sizeof(disk),stdout)==sizeof(disk));
    }
    ice_log_event(6);
    assert(!ice_log_enabled && ice_log_seq==23);
    assert(fwrite(disk,1,sizeof(disk),stdout)==sizeof(disk));
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'test.c').write_text(source)
            subprocess.run(['cc','-std=c11','-Werror','-Wall','-Wextra','test.c','-o','test'],
                           cwd=root, check=True)
            captures = subprocess.check_output([root/'test'])
        expected = ('audit result','RAM binding','disk ready','bsd','vfs init','APFS probe',
                    'graphics probe','mbuf init','socket init','device configuration',
                    'console ready','pseudo devices ready','IOBSD published',
                    'device configuration complete','network startup','root discovery',
                    'root mount','root mounted','owner mounts','before launchd','early panic')
        step = 2*log.SIZE
        self.assertEqual(len(captures), step*len(expected))
        for i, reason in enumerate(expected):
            rec = log.latest(captures[i*step:(i+1)*step], TOKEN)
            self.assertEqual((rec.reason, rec.sequence, rec.pages), (reason, i+3, 262144))
            self.assertIn(b'[trial] ms=', rec.text)
            self.assertIn(b'command_ms=7 copy_ms=12', rec.text)

    def test_machine_clock(self):
        import trial_timeout_audit as audit
        barrier, read = 0xd5033fdf, 0xd53be020
        words = (barrier, read | 8, 0, 0, barrier, read | 9, 0, barrier, read | 10)
        audit.check_read_clock(words, (2, 3))
        for index in (0,1,4,5,7,8):
            with self.assertRaisesRegex(ValueError, 'read clock'):
                audit.check_read_clock(words[:index]+(0xd503201f,)+words[index+1:], (2,3))
        for calls in ((0,3), (2,6), (2,), (2,3,6)):
            with self.assertRaisesRegex(ValueError, 'read clock'):
                audit.check_read_clock(words, calls)
        with self.assertRaisesRegex(ValueError, 'read clock'):
            audit.check_read_clock(words[:-1]+(read | 31,), (2,3))

    def test_read_timing(self):
        import build_trial_log as build
        code = """static int
opd_ufs_read10(void *dst) {
    int cnt=1, cdb=0;
\tint r = opd_ufs_scsi(0, cdb, 10, 2, OPD_DMA_DATA_OFF, cnt * OPD_SECTOR_SIZE);
    if (!r) {
\t\topd_io_copy_from(dst, (const volatile uint8_t *)(opd_dma_va + OPD_DMA_DATA_OFF), cnt * OPD_SECTOR_SIZE);
    }
    return r;
}
"""
        timed = build.time_read(code).replace(build.READ_CLOCK, "")
        with self.assertRaises(ValueError):
            build.time_read(code.replace("opd_io_copy_from", "other"))
        host = """
#include <assert.h>
#include <stdint.h>
static uint64_t ice_command_ticks, ice_copy_ticks, now;
static int error;
static uint64_t ice_read_clock(void) {return now;}
#define OPD_SECTOR_SIZE 4096
#define OPD_DMA_DATA_OFF 8192
#define opd_ufs_scsi(a,b,c,d,e,f) ((void)(b), (void)(f), now+=33, error)
#define opd_io_copy_from(a,b,c) ((void)(a), (void)(c), now+=73)
""" + timed + """
int main(void) {
    for (int i=0; i<10; ++i) assert(opd_ufs_read10(0)==0);
    error=1;
    assert(opd_ufs_read10(0)==1);
    assert(ice_command_ticks==330 && ice_copy_ticks==730);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'clock.c').write_text(host)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','clock.c','-o','clock'],
                           cwd=root, check=True)
            subprocess.run([root/'clock'],check=True)

    def test_strict_selection(self):
        with self.assertRaisesRegex(ValueError, 'journal'):
            trial.boot.build.build(None,None,None,None,journal=True)
        with self.assertRaisesRegex(ValueError, 'journal'):
            trial.mounts.compile_chain(None,None,journal=True)
        with self.assertRaisesRegex(ValueError, 'journal'):
            trial.mounts.compile_chain(None,None,mount_timeout=True,trace_bsd=True)

    def test_storage_order(self):
        f = fixtures.FrozenBoot
        self.addCleanup(f.doClassCleanups)
        f.setUpClass()
        pin, _ = trial.boot.verify(f.raw, f.proof)
        for enabled in (False,True):
            with tempfile.TemporaryDirectory() as tmp:
                pkg = trial.boot.build.stage(Path(tmp), f.raw, pin.hex())/'package'
                trial.boot.prepare(pkg,f.raw,f.proof)
                trial.prepare(pkg,journal=enabled)
                src = (pkg/'IcelandSourceStorage.cpp').read_text()
                if not enabled:
                    self.assertNotIn('iceland_trial_stage',src)
                    continue
                markers = ('volume check returned','iceland_trial_stage(8)', 'IOMallocZero(trialBytes)',
                           'RAM pool %u','iceland_trial_stage(9)', 'if (!ready) {\n        if (pool)',
                           'trial disk ready','iceland_trial_stage(10)','registerService();\n    return true;')
                positions = [src.index(m) for m in markers]
                self.assertEqual(positions, sorted(positions))

    @unittest.skipUnless(os.getenv('ICE_PLUS37_TREE'), 'private plus37 tree required')
    def test_detailed_mount_chain(self):
        import trial_timeout_audit as audit
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(os.environ['ICE_PLUS37_TREE'])
            root = Path(tmp).resolve()
            trial.mounts.compile_chain(tree,root,mount_timeout=True,journal=True,trace_bsd=True)
            src = (root/'trial/bsd_init.c').read_text()
            for n, call in enumerate(('vfsinit','native_apfs_load_probe','native_mobile_graphics_load_probe',
                                      'mbinit','socketinit','bsd_autoconf','net_init_run'),16):
                stage = n if n < 22 else 23
                self.assertIn(f'iceland_trial_stage({stage});\n\t{call}();',src)
            self.assertIn('bsd_autoconf();\n\ticeland_trial_stage(22);',src)
            steps = ('kminit();', 'iceland_trial_stage(24);', '(*pi->ps_func)(pi->ps_count);',
                     'iceland_trial_stage(25);', 'result = IOKitBSDInit();',
                     'iceland_trial_stage(26);', 'native_legacy_display_late_probe();')
            offsets = [src.index(step) for step in steps]
            self.assertEqual(sorted(offsets), offsets)
            self.assertEqual(audit.DETAILED['bsd_autoconf'], (24,25,26))
            self.assertEqual(audit.DETAILED['bsd_init'],(3,*range(16,24),11,12,13))

    @unittest.skipUnless(os.getenv('ICE_PLUS37_TREE'), 'private plus37 tree required')
    def test_mount_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(os.environ['ICE_PLUS37_TREE'])
            root = Path(tmp).resolve()
            trial.mounts.compile_chain(tree,root,mount_timeout=True,journal=True)
            for name, codes in [('bsd_init.c',(3,11,12,13)), ('kern_exec.c',(14,15))]:
                source = (root/'trial'/name).read_text()
                for code in codes:
                    self.assertEqual(source.count(f'iceland_trial_stage({code})'),1)
            trial.mounts._check_symbols(trial.mounts._symbols(root/'trial','chain.o'), ('iceland_trial_stage',))


@unittest.skipUnless(os.getenv('ICE_JOURNAL_TEST') == '1', 'local diagnostic kernel required')
class LinkedStages(unittest.TestCase):
    def test_required_calls(self):
        import struct
        import trial_timeout_audit as audit
        native = Path(os.environ['ICE_TRIAL_NATIVE']).read_bytes()
        kernel = Path(os.environ['ICE_TRIAL_KERNEL']).read_bytes()
        detailed = os.getenv('ICE_TRACE_BSD') == '1'
        report = audit.verify_stages(native,kernel,trace_bsd=detailed)
        self.assertEqual(report['journal_stages'],20 if detailed else 9)
        with self.assertRaises(ValueError):
            audit.verify_stages(native,kernel,trace_bsd=not detailed)
        stages = audit.DETAILED if detailed else audit.STAGES
        for blob, base in ((native,0), (kernel,audit._kernel(kernel))):
            symbols, delta, _ = audit._symbols(blob,base,journal=True)
            if detailed:
                off = symbols['opd_ufs_read10']+delta
                words = struct.unpack_from('<128I',blob,off)
                i = words.index(0xd5033fdf)
                bad = bytearray(blob)
                struct.pack_into('<I',bad,off+4*(i+1),0xd503201f)
                with self.assertRaisesRegex(ValueError, 'read clock'):
                    audit._stages(bytes(bad),base,stages)
            pc = symbols['bsd_init']
            words = struct.unpack_from('<512I',blob,pc+delta)
            idx = audit._edges(words, pc, {symbols['iceland_trial_stage']:'stage'})[0][0]
            for change in (idx-1,idx):
                bad = bytearray(blob)
                struct.pack_into('<I',bad,pc+delta+4*change,0xd503201f)
                with self.assertRaises(ValueError):
                    audit._stages(bytes(bad),base,stages)


if __name__ == '__main__':
    unittest.main()
