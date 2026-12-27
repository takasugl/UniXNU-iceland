# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host veto tests. ICE_PLUS37_TREE enables the private arm64e compile comparison."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import frozen_vfs as vfs
import rehearse_xnu_mounts as mounts


class LiveRole(unittest.TestCase):
    def test_unknown_source_rejected(self):
        for data in (b'', vfs.LIVE, bytearray(vfs.BEFORE)):
            with self.assertRaises(ValueError):
                vfs.transform(data)

    def test_live_root_and_inflight_revocation(self):
        # Mock only the two added vetoes. No host filesystem calls are made
        # by this executable, and no original authorization path is emulated.
        source = b'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
typedef int dev_t;
typedef int *vnode_t;
typedef int *mount_t;
enum { NODEV = -1, EAUTH = 80 };
static int system_root, other_root, mounted, other_mount;
static vnode_t rootvnode;
static int rootvnode_rw_lock, refs, calls, fail_at, changed_at, retired_at, opened;
volatile int native_owner_root_accepted;
volatile dev_t native_owner_root_selected_device, native_owner_root_mount_device;
static void lck_rw_lock_shared(int *lock) { assert(!*lock); ++*lock; }
static void lck_rw_unlock_shared(int *lock) { assert(*lock == 1); --*lock; }
static vnode_t vfs_rootvnode(void) { if (rootvnode) ++refs; return rootvnode; }
static void vnode_put(vnode_t v) { assert(v && refs && !rootvnode_rw_lock); --refs; }
static mount_t vnode_mount(vnode_t v) { return v == &system_root ? &mounted : &other_mount; }
static dev_t vnode_specrdev(dev_t device) { return device; }
int iceland_check_system_root(vnode_t v, dev_t selected, dev_t device) {
    assert(!rootvnode_rw_lock && refs == 1 && v == &system_root && selected == 7 && device == 7);
    ++calls;
    if (calls == changed_at) rootvnode = &other_root;
    if (calls == retired_at) native_owner_root_accepted = 0;
    return calls == fail_at ? 0 : 1;
}
''' + vfs.LIVE + b'''
static int test(bool owner, mount_t mp, dev_t devvp) {
''' + vfs.BEFORE + b'''
    ++opened;
''' + vfs.AFTER + b'''
    return owner ? 0 : EAUTH;
}
static void reset(void) {
    assert(!refs && !rootvnode_rw_lock);
    rootvnode = &system_root;
    native_owner_root_accepted = 1;
    native_owner_root_selected_device = native_owner_root_mount_device = 7;
    fail_at = changed_at = retired_at = calls = opened = 0;
}
int main(void) {
    reset(); assert(test(true, &mounted, 7) == 0 && calls == 2);
    reset(); assert(test(false, &mounted, 7) == EAUTH && calls == 1);
    reset(); assert(test(true, &other_mount, 7) == EAUTH);
    reset(); assert(test(true, NULL, 7) == EAUTH);
    reset(); assert(test(true, &mounted, 8) == EAUTH);
    reset(); native_owner_root_accepted = 0;
    assert(test(true, &mounted, 7) == EAUTH && !opened);
    reset(); native_owner_root_selected_device = 8;
    assert(test(true, &mounted, 7) == EAUTH && !opened);
    reset(); rootvnode = NULL;
    assert(test(true, &mounted, 7) == EAUTH && !opened);
    for (int stage = 1; stage <= 2; ++stage) {
        reset(); fail_at = stage;
        assert(test(true, &mounted, 7) == EAUTH && opened == stage-1);
        reset(); changed_at = stage;
        assert(test(true, &mounted, 7) == EAUTH && opened == stage-1);
        reset(); retired_at = stage;
        assert(test(true, &mounted, 7) == EAUTH && opened == stage-1);
    }
    reset();
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / 'live'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-xc', '-', '-o', exe],
                           input=source, check=True, cwd=folder, timeout=30)
            subprocess.run([exe], check=True, cwd=folder, timeout=10)


@unittest.skipUnless(os.environ.get('ICE_PLUS37_TREE'), 'set ICE_PLUS37_TREE for the pinned XNU test')
class PinnedSource(unittest.TestCase):
    def setUp(self):
        self.tree = Path(os.environ['ICE_PLUS37_TREE']).resolve(strict=True)
        self.enterContext(patch.dict(mounts.RECIPES, {vfs.VFS: vfs.RECIPE}))
        self.enterContext(patch.dict(mounts.PINS, {vfs.VFS: vfs.VFS_PIN, vfs.RECIPE: vfs.RECIPE_PIN}))
        self.source = mounts._input(self.tree, vfs.VFS)
        self.recipe = mounts._input(self.tree, vfs.RECIPE)

    def test_only_inserts_checks(self):
        modified = vfs.transform(self.source)
        original = modified
        for insertion in (vfs.LIVE, vfs.BEFORE, vfs.AFTER):
            self.assertEqual(original.count(insertion), 1)
            original = original.replace(insertion, b'')
        self.assertEqual(original, self.source)
        body = modified.split(b'native_owner_root_authenticated_open(', 1)[1].split(b'#endif', 1)[0]
        ordered = (b'if (!native_owner_root_accepted', vfs.BEFORE, b'openat_dprotected_internal(',
                   b'file_vnode(fd', b'owner = devvp &&', vfs.AFTER, b'vnode_put(devvp)',
                   b'file_drop(fd)', b'if (!owner)', b'close_nocancel(', b'*retval = fd;')
        pos = 0
        for token in ordered:
            pos = body.index(token, pos) + len(token)
        for data in (modified, self.source[:-1], self.source + b' '):
            with self.assertRaises(ValueError):
                vfs.transform(data)

    def test_arm64e_original_and_trial(self):
        with tempfile.TemporaryDirectory() as folder:
            diagnostics = []
            for modified in (False, True):
                work = Path(folder) / ('trial' if modified else 'original')
                work.mkdir(mode=0o700)
                code = vfs.transform(self.source) if modified else self.source
                (work / vfs.VFS.name).write_bytes(code)
                args = mounts._arguments(self.tree, self.recipe, work, modified, vfs.VFS)
                run = subprocess.run(args, stderr=subprocess.PIPE, text=True, **mounts._settings(work))
                self.assertEqual(run.returncode, 0, run.stderr[-1536:])
                mounts._object(work, vfs.RECIPE.stem)
                symbols = mounts._symbols(work, vfs.RECIPE.stem)
                if modified:
                    mounts._check_symbols(symbols, vfs.CALLS)
                else:
                    self.assertNotIn('_iceland_check_system_root', symbols)
                diagnostics.append([re.sub(r':\d+:(\d+: warning:)', r':\1', line)
                                    for line in run.stderr.splitlines() if 'warning:' in line])
            self.assertEqual(*diagnostics)
        self.assertEqual(self.source, mounts._input(self.tree, vfs.VFS))
        self.assertEqual(self.recipe, mounts._input(self.tree, vfs.RECIPE))


if __name__ == '__main__':
    unittest.main()
