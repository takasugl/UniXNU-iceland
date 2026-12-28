# SPDX-License-Identifier: BSD-2-Clause-Patent
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import build_trial_log as build
from test_trial_log import log_host, TOKEN
import trial_log as log


class LateProbes(unittest.TestCase):
    def test_high_stages_and_terminal_reserve(self):
        source = log_host(TOKEN).split('    ice_log_progress_locked(262143);')[0] + r"""
    ice_log_progress_locked(1);
    iceland_trial_stage(46);
    assert(ice_log_seq == 1);
    for (unsigned n=27; n<=45; ++n) {
        iceland_trial_stage(n);
        assert(ice_log_seq == n-25);
        iceland_trial_stage(n);
        assert(ice_log_seq == n-25);
        assert(fwrite(disk,1,sizeof(disk),stdout)==sizeof(disk));
    }
    ice_log_seq=63;
    iceland_trial_stage(11);
    assert(ice_log_seq==63);
    ice_log_event(6);
    assert(ice_log_seq==64 && !ice_log_enabled);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'probe.c').write_text(source)
            subprocess.run(['cc','-std=c11','-Werror','-Wall','-Wextra','probe.c','-o','probe'],
                           cwd=root, check=True)
            data = subprocess.check_output([root/'probe'])
        size = log.SIZE*2
        self.assertEqual(len(data), 19*size)
        for n in range(19):
            r = log.latest(data[n*size:(n+1)*size], TOKEN)
            self.assertEqual((r.sequence,r.reason), (n+2,log.REASONS[n+27]))
        self.assertEqual(log.REASONS[32], 'before Adreno')
        self.assertEqual(log.REASONS[45], 'before DisplayPort')

    @unittest.skipUnless(os.getenv('ICE_PROBE_TEST') == '1', 'local probe kernel required')
    def test_linked_sites(self):
        import trial_timeout_audit as audit
        import struct
        native = Path(os.environ['ICE_TRIAL_NATIVE']).read_bytes()
        kernel = Path(os.environ['ICE_TRIAL_KERNEL']).read_bytes()
        report = audit.verify_stages(native,kernel,trace_bsd=True,trace_probes=True)
        self.assertEqual(report['journal_stages'],39)
        with self.assertRaises(ValueError):
            audit.verify_stages(native,kernel,trace_probes=True)
        for data, base in ((native,0),(kernel,audit._kernel(kernel))):
            syms, delta, _ = audit._symbols(data,base,journal=True)
            off = syms['native_legacy_display_late_probe'] + delta
            words = struct.unpack_from('<1024I',data,off)
            idx = words.index(0x52800000 | (32 << 5))
            bad = bytearray(data)
            struct.pack_into('<I',bad,off+idx*4,0x52800000 | (31 << 5))
            with self.assertRaisesRegex(ValueError,'altered diagnostic stage'):
                audit._stages(bytes(bad),base,audit.PROBES)

    def test_unknown_source(self):
        with self.assertRaises(ValueError):
            build.trace_probes(b'unknown late probe')

    @unittest.skipUnless(os.getenv('ICE_DISPLAY_SOURCE'), 'private plus37 source required')
    def test_exact_source(self):
        data = Path(os.environ['ICE_DISPLAY_SOURCE']).read_bytes()
        staged = build.trace_probes(data)
        self.assertEqual(staged.count(b'iceland_trial_stage('), 20)
        for n in range(27,46):
            self.assertEqual(staged.count(f'iceland_trial_stage({n});'.encode()), 1)
        self.assertIn(b'iceland_trial_stage(32);\n    iceland_adreno840_probe();', staged)
        self.assertIn(b'iceland_trial_stage(44);\n    IOService *display = pendingLegacyDisplay;', staged)
        for invalid in (staged, data+b' '):
            with self.assertRaises(ValueError):
                build.trace_probes(invalid)


if __name__ == '__main__':
    unittest.main()
