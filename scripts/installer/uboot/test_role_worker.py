# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the exact trial worker against a host-only BSD scheduling model."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from trial_data_role import WORKER


MODEL = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

typedef pthread_mutex_t lck_mtx_t;
typedef pthread_t thread_t;
typedef int wait_result_t;
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#define LCK_ATTR_NULL NULL
#define THREAD_NULL ((pthread_t)0)
#define KERN_SUCCESS 0
#define PVFS 0
#define NULLVP NULL
#define NATIVE_OWNER_DATA_MOUNT_POINT "/System/Volumes/Data"
#define ICE_VM "/System/Volumes/VM"
enum { MNT_NOFOLLOW=1, MNT_NOSUID=2, MNT_NODEV=4, MNT_NOEXEC=8, MNT_DONTBROWSE=16,
       KERNEL_MOUNT_DATAVOL=8, KERNEL_MOUNT_VMVOL=16, kernel_task=1 };
#define lck_mtx_init(l,g,a) assert(!pthread_mutex_init(l,a))
#define lck_mtx_destroy(l,g) assert(!pthread_mutex_destroy(l))
#define lck_mtx_lock(l) assert(!pthread_mutex_lock(l))
#define lck_mtx_unlock(l) assert(!pthread_mutex_unlock(l))
#define vfs_context_kernel() 1
#define current_task() task
#define vnode_mount(v) (v)
#define thread_terminate(x) ((void)0)
#define thread_deallocate(x) ((void)0)
#define printf(...) ((void)0)
static pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
static int mode, task, rootvnode, mounts, expected, status;
static thread_t thread;
static bool joined;
static void (*callback)(void *, int);
static void *run(void *arg) { callback(arg, 0); return NULL; }
static int kernel_thread_start(void (*f)(void *, int), void *arg, thread_t *out) {
    if (mode == 0) return -1;
    callback = f;
    assert(!pthread_create(out, NULL, run, arg));
    thread = *out;
    if (mode == 1) {
        assert(!pthread_join(thread, NULL));
        joined = true;
    }
    return 0;
}
static void wakeup(bool *p) {
    assert(*p);
    assert(!pthread_cond_signal(&condition));
}
static int msleep(bool *p, lck_mtx_t *l, int pri, const char *name, void *ts) {
    assert(!*p && pri == PVFS && name && !ts);
    return pthread_cond_wait(&condition, l);
}
static int kernel_mount(const char *fs, void *parent, void *node, const char *path,
                        int root, int len, int flags, int role, int ctx) {
    assert(!strcmp(fs, "apfs") && !parent && !node && root == 1 && !len && ctx == 1);
    assert(role == expected && task == kernel_task);
    assert(!strcmp(path, role == 8 ? NATIVE_OWNER_DATA_MOUNT_POINT : ICE_VM));
    assert(flags == (role == 8 ? 17 : 31));
    mounts++;
    return status;
}
"""


CASES = r"""
int main(void) {
    for (int i=0; i<720; i++) {
        mode = i % 3;
        expected = (int[]){8,16,0,24}[(i/3)%4];
        task = (i/12)%3 != 0;
        rootvnode = (i/36)%2;
        status = (i/72)%2 ? 45 : 0;
        mounts = 0;
        joined = false;
        bool valid = task && rootvnode && (expected == 8 || expected == 16);
        int result = ice_role_start(expected);
        if (mode && !joined) assert(!pthread_join(thread, NULL));
        assert(result == (!mode ? EAGAIN : valid ? status : EINVAL));
        assert(mounts == (mode && valid));
    }
}
"""


class Worker(unittest.TestCase):
    @unittest.skipUnless(shutil.which('cc'), 'host C compiler required')
    def test_thread_start_completion_and_propagation(self):
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder)/'worker'
            subprocess.run(['cc', '-std=c11', '-pthread', '-Wall', '-Wextra', '-Werror',
                            '-x', 'c', '-', '-o', exe], input=MODEL+WORKER+CASES,
                           text=True, timeout=30, check=True)
            subprocess.run([exe], check=True, timeout=15)


if __name__ == '__main__':
    unittest.main()
