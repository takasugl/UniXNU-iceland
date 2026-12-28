# SPDX-License-Identifier: BSD-2-Clause-Patent
from pathlib import Path
import subprocess
import tempfile
import unittest

import trial_wait as wait


class Wait(unittest.TestCase):
    def test_sources(self):
        for name in ('sched_prim', 'kern_newsysctl', 'other'):
            with self.assertRaises(ValueError):
                wait.instrument(name, b'changed')

    def test_filter(self):
        code = r'''
#include <stdint.h>
#include <stdio.h>
#include <assert.h>
#define TH_WAIT 1
#define TH_UNINT 2
struct sim {unsigned state; uint64_t thread_id;};
typedef struct sim *thread_t;
static unsigned backtrace(uintptr_t *frames, unsigned n, void *a, void *b);
''' + wait.HOOK + r'''
static unsigned backtrace(uintptr_t *frames, unsigned n, void *a, void *b) {
    assert(n==12 && !a && !b);
    frames[0]=(uintptr_t)&ice_block_tid+8;
    frames[1]=(uintptr_t)&ice_block_tid-4;
    return 2;
}
int main(void) {
    struct sim t={3,55};
    ice_block_note(&t);
    ice_block_tid=56;
    ice_block_note(&t);
    ice_block_tid=55;
    t.state=1;
    ice_block_note(&t);
    ice_block_report(5);
    t.state=3;
    ice_block_note(&t);
    ice_block_report(30);
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'test.c').write_text(code)
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', 'test.c', '-o', 'test'], cwd=tmp, check=True)
            lines = subprocess.check_output(['./test'], cwd=tmp).decode().splitlines()
        self.assertIn('blocks=0', lines[0])
        self.assertIn('blocks=1', lines[1])
        self.assertIn(f'tags={wait.tag(8)},{wait.tag(-4)},0,', lines[1])
        self.assertNotIn('0x', str(lines))
