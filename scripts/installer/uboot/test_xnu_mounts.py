# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests. Set ICE_PLUS37_TREE to the private plus37 build's tree on macOS."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import rehearse_xnu_mounts as mounts


class GuardTests(unittest.TestCase):
    def test_root_decision_rechecks_role_and_mount(self):
        self.assertIn('iceland_check_system_root', mounts.CHAIN_DEFS)
        self.assertIn('iceland_check_system_root', mounts.PAIRED)
        self.assertIn('device == rootdev && device != NODEV', mounts.ROOT_CHECK)
        self.assertIn('native_verified_block_root_authorized(device) == 1 &&', mounts.ROOT_CHECK)
        self.assertIn('iceland_check_system_root(rootvnode, rootdev, device) == 1', mounts.ROOT_CHECK)
        self.assertIn('ice_mounted(vp, selected, actual, XNU_OWNER_ROOT_VOLUME_UUID, ICE_SYSTEM_ROLE)',
                      mounts.GATES)
        self.assertNotIn('ICE_PREBOOT_ROLE', mounts.ROOT_CHECK)

    def test_four_units_require_real_manifest_and_original_auth(self):
        self.assertIn('native_owner_publish_boot_manifest', mounts.PAIRED)
        self.assertNotIn('native_owner_publish_boot_manifest', mounts.UNRESOLVED)
        self.assertIn('iceland_verified_apfs_role', mounts.UNRESOLVED)
        self.assertIn('native_verified_block_root_authorized', mounts.ROOT_CALLS)
        self.assertIn('VNOP_IOCTL', mounts.ROOT_CALLS)
        self.assertIn('native_verified_block_manifest_sha384', mounts.MANIFEST_CALLS)
        self.assertIn('native_owner_publish_boot_manifest', mounts.MANIFEST_DEFS)
        for required, defined in ((mounts.ROOT_CALLS, mounts.ROOT_DEFS),
                                  (mounts.MANIFEST_CALLS, mounts.MANIFEST_DEFS),
                                  (mounts.CHAIN_CALLS, mounts.CHAIN_DEFS)):
            lines = ['(undefined) external _' + n for n in required]
            lines += ['0000000000000020 (__TEXT,__text) external _' + n for n in defined]
            mounts._check_symbols('\n'.join(lines), required, defined)
            for i, entry in enumerate(lines):
                opposite = ('0000000000000010 (__TEXT,__text)' if i < len(required) else '(undefined)')
                for bad in ('', entry+'\n'+entry, entry.replace(' external ', ' weak external '),
                            opposite + ' external ' + entry.split()[-1]):
                    with self.subTest(symbol=entry, bad=bad), self.assertRaises(ValueError):
                        mounts._check_symbols('\n'.join(lines[:i]+[bad]+lines[i+1:]), required, defined)

    def test_no_hardware_or_missing_role_substitutes_in_chain(self):
        lines = ['(undefined) external _' + n for n in mounts.CHAIN_CALLS]
        lines += ['0000000000000020 (__TEXT,__text) external _' + n for n in mounts.CHAIN_DEFS]
        mounts.check_chain('\n'.join(lines))
        for name in ('opd2513_bsd_checkpoint', 'opd2513_ufs_checkpoint', 'opd_ufs_unixnu_read',
                     'iceland_create_ufs_window', 'iceland_verified_apfs_role'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                mounts.check_chain('\n'.join(lines + ['0000000000000040 (__TEXT,__text) external _' + name]))

    def test_firmlink_rows_and_errors(self):
        program = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <string.h>
''' + mounts.LINK_POLICY + r'''
int main(void) {
    assert(ice_link_path("/private", "private"));
    assert(ice_link_path("/a b/d", "a b/d"));
    assert(!ice_link_path("/private", "Users"));
    assert(!ice_link_path("/../private", "../private"));
    assert(!ice_link_path("/a//b", "a//b"));
    assert(!ice_link_path("/a/.", "a/."));
    assert(!ice_link_path("/dir/", "dir/"));
    assert(ice_optional_source("/AppleInternal", ENOENT));
    assert(!ice_optional_source("/Applications", ENOENT));
    assert(!ice_optional_source("/private", ENOENT));
    assert(!ice_optional_source("/AppleInternal", EIO));
    assert(!ice_optional_source("/AppleInternal", ELOOP));
    assert(!ice_optional_source("/AppleInternal", ENOTDIR));
}
'''
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / 'links'
            subprocess.run(['cc', '-std=c11', '-Werror', '-Wall', '-x', 'c', '-', '-o', exe],
                           cwd=folder, input=program, text=True, check=True, timeout=45)
            subprocess.run([exe], cwd=folder, check=True, timeout=5)

    def test_pair_requires_real_observation_and_unresolved_authority(self):
        expected = ['0000000000000010 (__TEXT,__text) external _' + n for n in mounts.PAIRED]
        expected += ['(undefined) external _' + n for n in mounts.UNRESOLVED]
        mounts.check_pair('\n'.join(expected))
        for i, name in enumerate(expected):
            for replacement in ('', name.replace(' external ', ' weak external '), name + '\n' + name):
                with self.subTest(name=name, bad=replacement), self.assertRaises(ValueError):
                    mounts.check_pair('\n'.join(expected[:i]+[replacement]+expected[i+1:]))
        for extra in ('_opd_ufs_unixnu_write', '_iceland_create_ufs_window', '_opd2513_ufs_checkpoint',
                      '_opd2513_ufs_heartbeat_flush', '_iceland_verified_apfs_role'):
            with self.assertRaises(ValueError):
                mounts.check_pair('\n'.join(expected + ['0000000000000020 (__TEXT,__text) external '+extra]))

    def test_pair_requires_map_and_digest_together(self):
        with self.assertRaisesRegex(ValueError, 'both'):
            mounts.rehearse(Path('/missing'), mapping=Path('/missing'))
        with self.assertRaisesRegex(ValueError, 'both'):
            mounts.rehearse(Path('/missing'), pin='0'*96)

    def test_foreign_inputs(self):
        with self.assertRaises(ValueError):
            mounts.transform(b'int main(void) { return 0; }')
        with self.assertRaises(ValueError):
            mounts._header(b'#define XNU_OWNER_DATA_VOLUME_UUID ""')
        with self.assertRaises(ValueError):
            mounts._arguments(Path('/tree'), b'{"arguments":["cc","@rsp"]}', Path('/scratch'), True)
        with self.assertRaises(ValueError):
            mounts._root_source(b'')

    def test_no_compiler_on_wrong_tree(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(mounts.subprocess, 'run') as run:
            src = Path(folder) / mounts.EXEC
            src.parent.mkdir(parents=True)
            src.write_bytes(b'unknown source')
            with self.assertRaises(ValueError):
                mounts.rehearse(folder)
            run.assert_not_called()
            src.rename(src.with_suffix('.other'))
            src.symlink_to(src.with_suffix('.other'))
            with self.assertRaisesRegex(ValueError, 'original regular input'):
                mounts.rehearse(folder)
            run.assert_not_called()

    def test_missing_weak_or_defined_guard(self):
        # Synthetic nm text only. No substitute for any verification API.
        names = ['(undefined) external _' + key for key in mounts.REQUIRED]
        for i, name in enumerate(names):
            for substitute in ('', name.replace('external', 'weak external'), name.replace('(undefined)', '(__TEXT,__text)')):
                with self.subTest(name=name, substitute=substitute), self.assertRaises(ValueError):
                    mounts._check_symbols('\n'.join(names[:i] + [substitute] + names[i+1:]))

    def test_refuses_nonlocal_identity(self):
        self.assertIn('iceland_verified_apfs_role(root, target, identifier, role) == 1', mounts.GATES)
        self.assertIn('iceland_observed_apfs_role', mounts.REQUIRED)
        self.assertIn('iceland_observed_apfs_role(root, target, identifier, role) == 1 &&', mounts.GATES)
        self.assertIn('actual != expected', mounts.GATES)
        self.assertIn('VFSATTR_IS_SUPPORTED(&attrs, f_uuid)', mounts.GATES)
        self.assertIn('link == file', mounts.GATES)
        self.assertIn('vnode_mount(file) == mp', mounts.GATES)
        self.assertNotIn('KERNEL_MOUNT_NOAUTH', mounts.WRITABLE)
        self.assertIn('KERNEL_MOUNT_VMVOL', mounts.WRITABLE)
        self.assertIn('!vfs_isswapmount', mounts.WRITABLE)


@unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('ICE_PLUS37_TREE'),
                     'requires the private plus37 build and Xcode')
class Plus37Trial(unittest.TestCase):
    def setUp(self):
        self.tree = Path(os.environ['ICE_PLUS37_TREE']).resolve(strict=True)
        self.inputs = {key: mounts._input(self.tree, key) for key in mounts.PINS}

    def test_pinned_changes(self):
        for name, data in self.inputs.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                mounts._check(name, data + b'\n')
        code = mounts.transform(self.inputs[mounts.EXEC])
        with self.assertRaises(ValueError):
            mounts.transform(code.encode())
        cache = code[code.index('native_owner_cache_prepare(proc_t'):code.index('extern int native_ram_block_volume_seed')]
        for token in ('native_verified_block_volume_device', 'native_verified_block_root_authorized(actual)',
                      'ice_role(root_device, selected, volume, ICE_PREBOOT_ROLE)', 'vfs_setmntsystem(cache_mount)',
                      'ice_cryptexes(cache_mount)', 'native_owner_cache_root_recheck = root_recheck',
                      'native_owner_publish_boot_manifest', 'DYLD_SHARED_CACHE_DIR=', 'MNT_RDONLY'):
            self.assertIn(token, cache)
        self.assertLess(cache.index('ice_role('), cache.index('mount(p,'))
        self.assertLess(cache.index('native_owner_cache_root_recheck ='), cache.index('native_owner_publish_boot_manifest'))
        self.assertNotIn('MNT_UNION', cache)
        for token in ('native_owner_macos_boot_shims(', 'dyld_flags |= UINT64_C(8)', 'native_owner_macos_cryptex_view(',
                      'native_owner_macos_app_cryptex(', 'native_owner_macos_vm_volume(', '/private/var/vm',
                      'native_owner_macos_hardware_volume('):
            self.assertNotIn(token, code)
        data = code[code.index('native_owner_macos_data_prepare(proc_t'):code.index('load_init_program_at_path(proc_t')]
        for token in ('native_ram_block_volume_seed', 'ice_seed(', 'ice_role(', 'mount(p,', 'actual != device',
                      'ice_mounted(', 'vfs_setmntsystem(', 'native_owner_data_firmlinks(', 'ice_vm(', 'ice_recheck('):
            self.assertIn(token, data)
            data = data.split(token, 1)[1]
        self.assertIn('ice_recheck(', data)
        self.assertIn('if (cache_error) panic(', code)
        self.assertIn('if (data_error) panic(', code)
        self.assertNotIn('opd2513_ufs_checkpoint(', code)
        self.assertIn('"/sbin/launchd", init_envp', code)
        link = code[code.index('native_owner_data_firmlinks(vfs_context_t'):code.index('ice_seed(uint64_t')]
        self.assertLess(link.index('ice_optional_source(line, result)'), link.index('vnode_lookup(target_path'))
        self.assertLess(link.index('if (source) vnode_put(source)'), link.index('if (result) { error = result;'))
        self.assertEqual(link.count('skipped++; continue;'), 1)

    def test_owner_and_compiler(self):
        header = mounts._header(self.inputs[mounts.OWNER])
        self.assertIn('6C5FAC82-031F-54A5-A382-70BCECC8CDAB', header)
        self.assertIn('CCF84275-2FB6-511C-BA6C-B994402DC487', header)
        self.assertIn('XNU_OWNER_ROOT_VOLUME_UUID', header)
        self.assertIn('XNU_OWNER_DATA_VOLUME_UUID', header)
        self.assertNotIn('XNU_OWNER_CACHE_VOLUME_UUID', header)
        self.assertNotIn('XNU_OWNER_APP_VOLUME_UUID', header)
        args = mounts._arguments(self.tree, self.inputs[mounts.RECIPE], Path('/path with spaces'), True)
        self.assertEqual(args[2:6], ['kern_exec.c', '-o', 'kern_exec.o', '-c'])
        self.assertIn('/path with spaces/owner-data-volume.h', args)
        self.assertIn('XNU_OWNER_UNION_SYSTEMOS=0', args)
        self.assertNotIn('XNU_OWNER_UNION_SYSTEMOS=1', args)
        self.assertIn('XNU_OWNER_BOOT_MANIFEST=1', args)
        self.assertIn('XNU_NATIVE_RAM_BLOCK=1', args)

    def test_root_and_manifest_integrity(self):
        root = self.inputs[mounts.ROOT]
        original = root.decode().splitlines(keepends=True)
        clean = mounts._root_source(root)
        self.assertEqual(clean, ''.join(mounts.ROOT_CHECK if i == 1098 else line
                                       for i, line in enumerate(original, 1)
                                       if i not in (788, 789, 790, 791, 1030, 1033)).encode())
        self.assertNotIn(b'opd2513_', clean)
        for token in (b'FSIOC_KERNEL_ROOTAUTH', b'native_verified_block_root_authorized(device)',
                      b'if (autherr && !owner_authorized)', b'panic("rootvp not authenticated after mounting")'):
            self.assertIn(token, clean)
        manifest = self.inputs[mounts.MANIFEST]
        for token in (b'rootDevice == cacheDevice', b'native_verified_block_manifest_sha384(rootDevice',
                      b'native_verified_block_manifest_sha384(cacheDevice', b'VerifiedRoot.OwnerBootSet.v1',
                      b'chosen->getProperty("boot-manifest-hash")', b'actualSize == sizeof(digest)'):
            self.assertIn(token, manifest)

    def test_units_are_not_interchangeable(self):
        for source, flags in ((mounts.ROOT, ['XNU_OWNER_ROOT_AUDIT=1', 'XNU_OWNER_ROOT_TRUST=1']),
                              (mounts.MANIFEST, ['--driver-mode=g++', 'XNU_OWNER_BOOT_MANIFEST=1'])):
            recipe = mounts.RECIPES[source]
            for unified in (False, True):
                args = mounts._arguments(self.tree, self.inputs[recipe], Path('/path with spaces'), unified, source)
                self.assertEqual(args[2:5], [source.name, '-o', recipe.stem])
                self.assertIn(str(self.tree / recipe.parent), args)
                self.assertNotIn('XNU_OWNER_UNION_SYSTEMOS=0', args)
                for flag in flags:
                    self.assertIn(flag, args)
            for wrong in (self.inputs[mounts.RECIPE], self.inputs[recipe] + b' '):
                with self.assertRaises(ValueError):
                    mounts._arguments(self.tree, wrong, Path('/scratch'), True, source)

    def test_arm64e_trial(self):
        objects = [self.tree / recipe.with_suffix('') for recipe in mounts.RECIPES.values()]
        before = [hashlib.sha256(obj.read_bytes()).digest() for obj in objects]
        result = mounts.rehearse(self.tree)
        self.assertEqual(before, [hashlib.sha256(obj.read_bytes()).digest() for obj in objects])
        self.assertEqual(result['translation_units'],
                         ['kern_exec.c', 'bsd_init.c', 'IOKitBSDInit.cpp', 'vfs_syscalls.c'])
        self.assertTrue(result['xnu_partial_linked'])
        self.assertTrue(result['arm64e_compiled'])
        self.assertEqual(result['new_warnings'], 0)
        self.assertEqual(result['required_provider'], 'iceland_verified_apfs_role')
        self.assertFalse(result['storage_pair_linked'])
        for flag in ('linked', 'boot_authorized', 'device_tested'):
            self.assertIs(result[flag], False)


if __name__ == '__main__':
    unittest.main()
