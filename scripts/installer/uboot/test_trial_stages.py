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
    ice_log_progress_locked(262144);
    assert(ice_log_seq==2);
    iceland_trial_stage(4);
    iceland_trial_stage(2);
    iceland_trial_stage(16);
    assert(ice_log_seq==2 && ice_log_enabled);
    opd_ufs_hw_lock=1;
    iceland_trial_stage(8);
    assert(ice_log_seq==2 && opd_ufs_hw_lock==1);
    opd_ufs_hw_lock=0;
    unsigned events[]={8,9,10,3,11,12,13,14,15};
    for (unsigned i=0;i<9;i++) {
        iceland_trial_stage(events[i]);
        iceland_trial_stage(events[i]);
        assert(ice_log_seq==3+i && ice_log_enabled);
        assert(fwrite(disk,1,sizeof(disk),stdout)==sizeof(disk));
    }
    ice_log_event(6);
    assert(!ice_log_enabled && ice_log_seq==12);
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
        expected = ('audit result','RAM binding','disk ready','bsd','root discovery',
                    'root mount','root mounted','owner mounts','before launchd','early panic')
        step = 2*log.SIZE
        self.assertEqual(len(captures), step*len(expected))
        for i, reason in enumerate(expected):
            rec = log.latest(captures[i*step:(i+1)*step], TOKEN)
            self.assertEqual((rec.reason, rec.sequence, rec.pages), (reason, i+3, 262144))
            self.assertIn(b'[trial] ms=', rec.text)

    def test_strict_selection(self):
        with self.assertRaisesRegex(ValueError, 'journal'):
            trial.boot.build.build(None,None,None,None,journal=True)
        with self.assertRaisesRegex(ValueError, 'journal'):
            trial.mounts.compile_chain(None,None,journal=True)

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
        self.assertEqual(audit.verify_stages(native,kernel)['journal_stages'],9)
        for blob, base in ((native,0), (kernel,audit._kernel(kernel))):
            symbols, delta, _ = audit._symbols(blob,base,journal=True)
            pc = symbols['bsd_init']
            words = struct.unpack_from('<512I',blob,pc+delta)
            idx = audit._edges(words, pc, {symbols['iceland_trial_stage']:'stage'})[0][0]
            for change in (idx-1,idx):
                bad = bytearray(blob)
                struct.pack_into('<I',bad,pc+delta+4*change,0xd503201f)
                with self.assertRaises(ValueError):
                    audit._stages(bytes(bad),base)


if __name__ == '__main__':
    unittest.main()
