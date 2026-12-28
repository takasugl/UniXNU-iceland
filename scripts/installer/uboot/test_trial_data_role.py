# SPDX-License-Identifier: BSD-2-Clause-Patent
import os
from pathlib import Path
import tempfile
import unittest

import rehearse_xnu_mounts as mounts
import trial_data_role as role


class DataRole(unittest.TestCase):
    def test_diagnostic_only(self):
        for options in ({}, dict(mount_timeout=True, journal=True), dict(trace_bsd=True)):
            with self.assertRaises(ValueError):
                mounts.compile_chain(None, None, data_by_role=True, **options)
        with self.assertRaises(ValueError):
            role.transform(b'nonstandard mount')

    @unittest.skipUnless(os.environ.get('ICE_PLUS37_TREE'), 'private build tree required')
    def test_arm64e_role_chain(self):
        tree = Path(os.environ['ICE_PLUS37_TREE'])
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            mounts.compile_chain(tree, work, mount_timeout=True, journal=True, trace_bsd=True,
                                 data_by_role=True)
            source = (work/'trial/kern_exec.c').read_text()
            with self.assertRaises(ValueError):
                role.transform(source.encode())
            body = source.split('native_owner_macos_data_prepare(proc_t', 1)[1].split(
                'load_init_program_at_path(proc_t', 1)[0]
            for forbidden in ('KERNEL_MOUNT_NOAUTH', 'mount(p,', 'copyout(', 'MNT_UNION'):
                self.assertNotIn(forbidden, body)
            for flag in ('KERNEL_MOUNT_DATAVOL', 'KERNEL_MOUNT_VMVOL'):
                self.assertEqual(source.count(flag + ', vfs_context_kernel());'), 1)
                self.assertNotIn(flag + ', vfs_context_current());', source)
            self.assertIn('VNODE_LOOKUP_NOFOLLOW, &data_root, vfs_context_current()', body)
            self.assertIn('native_owner_data_firmlinks(vfs_context_current(), data_mount)', body)
            probe = source.split('ice_trial_update(proc_t', 1)[1].split('struct ice_role_request', 1)[0]
            self.assertNotIn('MNT_FORCE', probe)
            self.assertNotIn('KERNEL_MOUNT_NOAUTH', probe)
            self.assertEqual(probe.count('mount(p, &request, &result)'), 1)
            for check in ('role != ICE_DATA_ROLE', 'role != ICE_VM_ROLE', 'ice_device(',
                          'ice_readonly_member(', 'MNT_UPDATE | MNT_NOFOLLOW', 'mount(p,',
                          'vnode_lookup(', 'vnode_mount(after) != mp', 'ice_mounted('):
                self.assertIn(check, probe)
                probe = probe.split(check, 1)[1]
            self.assertIn('ice_trial_update(p, scratch, vm, root, selected, disk, ICE_VM_ROLE)', source)
            self.assertNotIn('kernel_mount(', body)
            worker = source.split('struct ice_role_request {', 1)[1].split('ice_vm(dev_t', 1)[0]
            self.assertNotIn('KERNEL_MOUNT_NOAUTH', worker)
            self.assertEqual(worker.count('kernel_mount('), 2)
            self.assertIn('current_task() == kernel_task', worker)
            self.assertIn('kernel_thread_start(ice_role_worker, &request, &helper)', worker)
            self.assertIn('while (!request.done)', worker)
            self.assertIn('msleep(&request.done, &request.lock, PVFS', worker)
            self.assertIn('thread_deallocate(helper)', worker)
            self.assertIn('lck_mtx_destroy(&request.lock', worker)
            self.assertIn('return request.error;', worker)
            self.assertIn('ice_role_start(KERNEL_MOUNT_VMVOL)', source)
            self.assertIn('MNT_NOFOLLOW | MNT_NOSUID | MNT_NODEV | MNT_NOEXEC | MNT_DONTBROWSE', worker)
            self.assertIn('NATIVE_OWNER_DATA_MOUNT_POINT', worker)
            self.assertIn('MNT_NOFOLLOW | MNT_DONTBROWSE', worker)
            for step in ('native_ram_block_volume_seed(', 'ice_seed(', 'ice_device(', 'ice_role(',
                         'vnode_mount(rootvnode)', 'ice_role_start(KERNEL_MOUNT_DATAVOL)', 'if (error) ice_role_failed(data_root, error);', 'VNODE_LOOKUP_NOFOLLOW',
                         'ice_trial_update(', 'actual != device', 'MNT_RDONLY', 'ice_mounted(', 'vfs_setmntsystem(',
                         'native_owner_data_firmlinks(', 'ice_vm(', 'ice_recheck(', 'ice_recheck('):
                self.assertIn(step, body)
                body = body.split(step, 1)[1]
            self.assertIn('RAM Data setup failed: %d stage=%d', source)
            self.assertIn('iceland_trial_mount_done()', source)
            self.assertIn('if (error || !cache_authorized || !root_recheck)', source)
            self.assertLess(source.index('RAM Preboot verification failed:'),
                            source.index('if (!native_owner_publish_boot_manifest('))
            self.assertNotIn('goto done;', source.split('native_owner_macos_data_prepare(proc_t', 1)[1]
                             .split('load_init_program_at_path(proc_t', 1)[0])
