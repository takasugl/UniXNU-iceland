# SPDX-License-Identifier: BSD-2-Clause-Patent
import os
from pathlib import Path
import tempfile
import unittest
import subprocess

import rehearse_xnu_mounts as mounts
import trial_post as post


class PostMount(unittest.TestCase):
    def test_opt_in(self):
        for flags in ({}, dict(trace_bsd=True, journal=True, mount_timeout=True)):
            with self.assertRaises(ValueError):
                mounts.compile_chain(None, None, post_mount=True, **flags)
        with self.assertRaises(ValueError):
            post.transform(b'other profile')

    def test_deadlines(self):
        harness = r"""
#include <assert.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
typedef void *thread_call_param_t;
typedef void (*fn)(void *, void *);
typedef struct { fn callback; void *arg; uint64_t at; } item;
typedef item *thread_call_t;
static unsigned count, failed, calls, resets;
static item queue[4];
#define THREAD_CALL_PRIORITY_KERNEL 1
#define THREAD_CALL_OPTIONS_ONCE 1
#define NSEC_PER_SEC 1000000000
static item *thread_call_allocate_with_options(fn callback,void *arg,int prio,int flags) {
    assert(prio==1 && flags==1 && count<4);
    if (count==failed) return NULL;
    item *i=&queue[count++];
    i->callback=callback; i->arg=arg; return i;
}
static void clock_interval_to_deadline(unsigned sec,unsigned scale,uint64_t *at) {
    assert(scale==NSEC_PER_SEC); *at=sec;
}
static int thread_call_enter_delayed(item *i,uint64_t at) {i->at=at; return 0;}
void iceland_trial_post_reset(void) {resets++;}
void iceland_trial_stage(unsigned n) {assert(n==46+calls); calls++;}
""" + post.MONITOR + r"""
int main(void) {
    assert(!ice_post_begin());
    ice_post_phase(1);
    failed=4;
    assert(ice_post_begin());
    assert(count==4 && queue[0].at==100 && queue[1].at==5 && queue[2].at==30 && queue[3].at==90);
    ice_post_image("WindowServer"); ice_post_image("other"); ice_post_image("launchd");
    assert(ice_images==3 && ice_seen==5);
    for(int i=1;i<4;i++) queue[i].callback(queue[i].arg,NULL);
    assert(calls==3 && !resets);
    queue[0].callback(queue[0].arg,NULL);
    assert(resets==1);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,'probe.c').write_text(harness)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','probe.c','-o','probe'],cwd=tmp,check=True)
            subprocess.run(['./probe'],cwd=tmp,check=True,stdout=subprocess.PIPE)

    @unittest.skipUnless(os.environ.get('ICE_PLUS37_TREE'), 'private build tree required')
    def test_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            mounts.compile_chain(Path(os.environ['ICE_PLUS37_TREE']),work,post_mount=True,
                                 data_by_role=True,trace_bsd=True,journal=True,mount_timeout=True)
            self.assertNotIn('ice_post_begin', (work/'original/kern_exec.c').read_text())
            source=(work/'trial/kern_exec.c').read_text()
            for s in ('if (!iceland_trial_mount_done()', 'if (!ice_post_begin()', 'iceland_trial_stage(15)',
                      'memorystatus_init_at_boot_snapshot();', 'ice_post_phase(1)', 'load_init_program_at_path(p,'):
                self.assertIn(s,source)
                source=source.split(s,1)[1]

    @unittest.skipUnless(os.getenv('ICE_POST_TEST') == '1', 'post-mount trial required')
    def test_linked_post(self):
        import struct
        import trial_timeout_audit as audit
        native = Path(os.environ['ICE_TRIAL_NATIVE']).read_bytes()
        kernel = Path(os.environ['ICE_TRIAL_KERNEL']).read_bytes()
        pid1 = os.getenv('ICE_PID1_TEST') == '1'
        for blob, base in ((native, 0), (kernel, audit._kernel(kernel))):
            audit.check_post(blob, base, pid1=pid1)
            symbols, delta, _ = audit._symbols(blob, base, journal=True, post=True)
            for fn, index in (('ice_post_begin', 5), ('ice_post_begin', 18),
                              ('ice_post_begin', 24), ('ice_post_sample', 33 if pid1 else 31),
                              ('ice_post_end', 1)):
                bad = bytearray(blob)
                struct.pack_into('<I', bad, symbols[fn]+delta+index*4, 0xd503201f)
                with self.assertRaises(ValueError):
                    audit.check_post(bytes(bad), base, pid1=pid1)
