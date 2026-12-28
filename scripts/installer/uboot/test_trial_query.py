# SPDX-License-Identifier: BSD-2-Clause-Patent
import subprocess
import tempfile
import unittest
from pathlib import Path

import trial_query as q


class Query(unittest.TestCase):
    def test_gate(self):
        import rehearse_xnu_mounts as m
        for query in (True, 1, 'yes'):
            with self.assertRaisesRegex(ValueError, 'query'):
                m.compile_chain(None, None, query=query)

    def test_unrecognized(self):
        for name in ('kern_exec', 'kern_synch', 'kern_newsysctl', 'other'):
            with self.assertRaises(ValueError):
                q.instrument(name, b'not the pinned trial')

    def test_observation(self):
        program = r"""
#include <stdint.h>
#include <stdio.h>
#include <assert.h>
static uint64_t tid;
static uint64_t current_thread(void) {return tid;}
#define thread_tid(x) (x)
""" + q.STATE + r"""
int main(void) {
    tid=77;
    assert(!ice_q_active());
    ice_q_bind(77);
    assert(ice_q_active());
    ice_q_start();
    ice_q_oid(1,"kern");
    ice_q_oid(2,"bootuuid");
    ice_q_mark(9);
    ice_q_sleep("test_wait");
    tid=78;
    ice_q_sleep("unrelated");
    assert(!ice_q_active());
    ice_q_report(5);
    tid=77;
    ice_q_start();
    ice_q_report(30);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,'test.c').write_text(program)
            subprocess.run(['cc','-std=c11','-Werror','-Wall','-Wextra','test.c','-o','test'], cwd=tmp,check=True)
            out = subprocess.check_output(['./test'],cwd=tmp).decode().splitlines()
        self.assertIn('seq=1 phase=9',out[0])
        self.assertIn('leaf=%u' % q.label('bootuuid'),out[0])
        self.assertIn('sleeps=1 wait=%u' % q.label('test_wait'),out[0])
        self.assertIn('seq=2 phase=1',out[1])
        self.assertIn('leaf=0',out[1])
        self.assertNotIn('bootuuid',str(out))
