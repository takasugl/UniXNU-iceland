# SPDX-License-Identifier: BSD-2-Clause-Patent
from pathlib import Path
import subprocess
import tempfile
import unittest

import trial_pid1 as cpu


class State(unittest.TestCase):
    def test_reject_other_profiles(self):
        with self.assertRaises(ValueError):
            cpu.transform(b'not the verified post-mount profile')

    def test_one_reference_per_sample(self):
        source = r"""
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
typedef struct uthread { uint16_t syscall_code; } *thread_t;
typedef unsigned *thread_info_t;
typedef unsigned mach_msg_type_number_t;
typedef struct { int seconds, microseconds; } stamp;
typedef struct { stamp user_time, system_time; int run_state; } thread_basic_info_data_t;
#define THREAD_BASIC_INFO_COUNT 5
#define THREAD_BASIC_INFO 1
#define KERN_SUCCESS 0
static int refs, calls;
static void thread_reference(thread_t t) { assert(t); refs++; }
static void thread_deallocate(thread_t t) { assert(t); refs--; }
static int thread_info(thread_t t,int flavor,thread_info_t p,unsigned *n) {
    assert(t && refs && flavor==1 && *n==5 && p);
    return ++calls == 2;
}
static thread_t get_bsdthread_info(thread_t t) {return t;}
static unsigned thread_get_block_hint(thread_t t) {return t?4:0;}
""" + cpu.STATE + r"""
int main(void) {
    struct uthread thread={92};
    ice_pid1_observe(5);
    ice_pid1_bind(&thread);
    ice_pid1_bind(&thread);
    assert(refs==2);
    ice_pid1_observe(30);
    ice_pid1_observe(30);
    assert(refs==1);
    ice_pid1_observe(5);
    ice_pid1_observe(90);
    assert(!refs && calls==2);
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp,'test.c').write_text(source)
            subprocess.run(['cc','-std=c11','-Werror','-Wall','-Wextra','test.c','-o','test'], cwd=tmp,check=True)
            output = subprocess.check_output(['./test'],cwd=tmp)
        self.assertEqual(output.count(b'call=92'),1)
