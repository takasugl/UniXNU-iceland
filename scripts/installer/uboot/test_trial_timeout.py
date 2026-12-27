# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the actual timer logic with a deterministic host thread-call queue."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

import trial_timeout as wt

HARNESS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#define NSEC_PER_SEC 1000000000
#define THREAD_CALL_PRIORITY_KERNEL 1
#define THREAD_CALL_OPTIONS_ONCE 1
typedef void *thread_call_param_t;
typedef void (*func)(void *, void *);
typedef void *thread_call_t;
static unsigned resets, frees, waits, fail, pending, in_cancel;
static func callback;
static void clock_interval_to_deadline(unsigned n, unsigned scale, uint64_t *out) {
    assert(n == 900 && scale == NSEC_PER_SEC);
    *out = 71 + (uint64_t)n*scale;
}
static void *thread_call_allocate_with_options(func f,void *arg,unsigned prio,unsigned opts) {
    assert(!arg && prio == 1 && opts == 1 && !callback);
    if (fail) return NULL;
    callback = f;
    return &callback;
}
static bool thread_call_enter_delayed(void *p, uint64_t deadline) {
    assert(p == &callback && deadline == 900000000071ULL);
    return pending;
}
static bool thread_call_cancel_wait(void *p) {
    assert(p == &callback && !waits++);
    if (in_cancel) callback(NULL,NULL);
    return false;
}
static bool thread_call_free(void *p) { assert(p == &callback && waits == 1 && !frees++); return true; }
void opd2513_psci_reset_now(const char *s) { assert(!strcmp(s, "iceland-mount-timeout")); ++resets; }
'''
CASES = r'''
int main(int argc, char **argv) {
    assert(argc == 2 && !iceland_trial_mount_done());
    const char *mode = argv[1];
    fail = !strcmp(mode,"allocation");
    pending = !strcmp(mode,"already-queued");
    in_cancel = !strcmp(mode,"racing");
    bool win = !strcmp(mode,"expired");
    int armed = iceland_trial_mount_begin();
    assert(!iceland_trial_mount_begin());
    if (fail || pending) {
        assert(!armed && !iceland_trial_mount_done() && !resets && frees == pending);
        return 0;
    }
    assert(armed);
    if (win) { callback(NULL,NULL); callback(NULL,NULL); }
    assert(iceland_trial_mount_done() == !win);
    assert(!iceland_trial_mount_done() && !iceland_trial_mount_begin());
    callback(NULL,NULL);
    assert(resets == win && frees == !win && waits == !win);
}
'''


class Timer(unittest.TestCase):
    def test_timer_diagnostics_are_counted_and_closed(self):
        sdk = '/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.5.sdk'
        line = f"clang: warning: no such include directory: '{sdk}/usr/local/include/iBoot' [-Wmissing-include-dirs]\n"
        other = line.replace('/usr/local/include/iBoot',
                             '//System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/AppleFeatures')
        self.assertEqual(wt.diagnostics(''), 0)
        self.assertEqual(wt.diagnostics(line + other), 2)
        for log in (line + line, line.replace('iBoot', 'unknown'), other + 'unexpected\n',
                    'timer.c:3:2: warning: pointer mismatch\n'):
            with self.subTest(log=log), self.assertRaises(ValueError):
                wt.diagnostics(log)

    def test_private_entries_must_survive(self):
        first = '0000000000000000 (__TEXT,__text) private external _one\n(undefined) external _old'
        second = '0000000000000008 (__TEXT,__text) external _two'
        combined = first + '\n' + second
        wt.preserved(first, second, combined)
        for output in (second, first, combined.replace('private external ', 'non-external '),
                       combined.replace('private external ', 'external '), combined + '\n' + second):
            with self.subTest(output=output), self.assertRaises(ValueError):
                wt.preserved(first, second, output)

    def test_delayed_call_lifecycle(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder/'test.c').write_text(HARNESS + wt.CALLBACK + CASES)
            subprocess.run([os.environ.get('CC','cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                            'test.c','-o','test'],cwd=folder,check=True)
            for case in ('complete','expired','allocation','racing','already-queued'):
                with self.subTest(case=case):
                    subprocess.run([folder/'test',case],cwd=folder,check=True,timeout=5)

    def test_unrecognized_mount_chain_refused(self):
        for name in ('bsd_init.c','IOKitBSDInit.cpp','kern_exec.c','other'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                wt.instrument(name,b'not the reviewed source')

    def test_verified_chain(self):
        if 'ICE_PLUS37_TREE' not in os.environ:
            self.skipTest('needs original XNU source')
        from rehearse_xnu_mounts import ROOT, MANIFEST, EXEC, _input, _root_source, transform
        tree = Path(os.environ['ICE_PLUS37_TREE']).resolve(strict=True)
        root = wt.instrument(ROOT.name,_root_source(_input(tree,ROOT)))
        self.assertLess(root.index(b'if (!iceland_trial_mount_begin()'),root.index(b'\tvfsinit();'))
        self.assertEqual(root.count(b'if (!iceland_trial_mount_begin()'),1)
        owner = wt.instrument(EXEC.name, transform(_input(tree,EXEC)).encode())
        self.assertLess(owner.index(b'if (data_error) panic('),owner.index(b'if (!iceland_trial_mount_done()'))
        self.assertNotIn(b'IOSetRecoveryBoot(BSD_BOOTFAIL_MEDIA_MISSING',
                         wt.instrument(MANIFEST.name,_input(tree,MANIFEST)))


if __name__ == '__main__':
    unittest.main()
