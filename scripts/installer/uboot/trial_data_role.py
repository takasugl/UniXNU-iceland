# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Opt-in Data-by-role mount for the timed, instrumented RAM trial only."""
import hashlib

from build_trial_log import once

# Exact post-instrumentation kern_exec input, before this specialization.
SOURCE = '1acf721216fd6c012505f8b1f281676a7a423a2f5fcb0bc12d2d1d2b4851d82f'

MOUNT = r"""#if !CONFIG_ROSV_STARTUP
#error APFS Data-by-role requires ROSV startup
#endif
	/* The previously authenticated System root selects its own Data member.
	 * Recheck the actual device, UUID, role and writable state before links. */
	if (!rootvnode || !vnode_mount(rootvnode)) { error = EAUTH; goto done; }
	native_owner_data_stage = 2;
	error = ice_role_start(KERNEL_MOUNT_DATAVOL);
	if (error) goto done;
	native_owner_data_stage = 3;
	error = vnode_lookup(NATIVE_OWNER_DATA_MOUNT_POINT, VNODE_LOOKUP_NOFOLLOW, &data_root, vfs_context_current());
"""


UPDATE = r"""
/* Role mounts can start read-only. Request the regular VFS update only
 * on the two verified members of the volatile boot disk. The original
 * read-write checks still run after the update. */
static __attribute__((noinline)) int
ice_trial_update(proc_t p, user_addr_t scratch, vnode_t vp, dev_t root, dev_t expected,
    const char *device, uint32_t role)
{
	if (!vp || (role != ICE_DATA_ROLE && role != ICE_VM_ROLE)) return EINVAL;
	const bool vm = role == ICE_VM_ROLE;
	const char *point = vm ? ICE_VM : NATIVE_OWNER_DATA_MOUNT_POINT;
	const char *uuid = vm ? ICE_VM_UUID : XNU_OWNER_DATA_VOLUME_UUID;
	mount_t mp = vnode_mount(vp);
	if (!mp || !p || !scratch || expected == root || expected == native_owner_cache_selected_device ||
	    !ice_device(device, expected) || (vfs_flags(mp) & MNT_ROOTFS) ||
	    (vm && !vfs_isswapmount(mp))) return EAUTH;
	if (!(vfs_flags(mp) & MNT_RDONLY)) return 0;
	if (!ice_readonly_member(vp, root, expected, uuid, role)) return EAUTH;

	/* The pinned owner APFS mount ABI uses a user-space device pointer.
	 * Use only the same reserved scratch window, never a caller's path. */
	uint8_t payload[0x150] = {0};
	user64_addr_t spec = scratch + 0x160;
	uint16_t mode = 1;
	uint32_t anonymous_owner = 99;
	memcpy(payload, &spec, sizeof(spec));
	memcpy(payload + 16, &mode, sizeof(mode));
	memcpy(payload + 0x144, &anonymous_owner, sizeof(anonymous_owner));
	memcpy(payload + 0x148, &anonymous_owner, sizeof(anonymous_owner));
	struct mount_args request = {.type = scratch + 0x100, .path = scratch + 0x120,
	    .flags = MNT_UPDATE | MNT_NOFOLLOW | MNT_DONTBROWSE, .data = scratch + 0x200};
	if (vm) request.flags |= MNT_NOSUID | MNT_NODEV | MNT_NOEXEC;
	if (strlen(point) >= 0x40 || strlen(device) >= 0x40) return EINVAL;
	int error, result = 0;
	if ((error = copyout("apfs", request.type, 5)) ||
	    (error = copyout(point, request.path, strlen(point) + 1)) ||
	    (error = copyout(device, spec, strlen(device) + 1)) ||
	    (error = copyout(payload, request.data, sizeof(payload)))) return error;
	error = mount(p, &request, &result);
	printf("[Iceland] APFS trial update role=%u error=%d ro=%d\n",
	    role, error, (vfs_flags(mp) & MNT_RDONLY) != 0);
	if (error) return error;
	vnode_t after = NULLVP;
	error = vnode_lookup(point, VNODE_LOOKUP_NOFOLLOW_ANY, &after, vfs_context_current());
	if (error) return error;
	if (vnode_mount(after) != mp || !ice_mounted(after, root, expected, uuid, role)) error = EAUTH;
	vnode_put(after);
	return error;
}
"""

FAILURE = r"""
static __attribute__((noreturn,noinline)) void
ice_role_failed(vnode_t vp, int code)
{
	if (vp) vnode_put(vp);
	native_owner_data_status = code;
	panic("RAM Data setup failed: %d stage=%d", code, native_owner_data_stage);
}
"""

WORKER = r"""
/* A VFS kernel context alone does not make PID 1 a kernel thread.
 * Use the BSD helper pattern. The caller keeps its verified root mounted
 * and waits for completion before checking the selected device. */
struct ice_role_request {
	lck_mtx_t lock;
	uint32_t role;
	int error;
	bool done;
};

static __attribute__((noinline)) int
ice_data_mount(void)
{
	return kernel_mount("apfs", NULLVP, NULLVP, NATIVE_OWNER_DATA_MOUNT_POINT,
	    vnode_mount(rootvnode), 0, MNT_NOFOLLOW | MNT_DONTBROWSE,
	    KERNEL_MOUNT_DATAVOL, vfs_context_kernel());
}

static __attribute__((noinline)) int
ice_vm_mount(void)
{
	return kernel_mount("apfs", NULLVP, NULLVP, ICE_VM, vnode_mount(rootvnode), 0,
	    MNT_NOFOLLOW | MNT_NOSUID | MNT_NODEV | MNT_NOEXEC | MNT_DONTBROWSE,
	    KERNEL_MOUNT_VMVOL, vfs_context_kernel());
}

static void
ice_role_worker(void *arg, __unused wait_result_t result)
{
	struct ice_role_request *r = arg;
	int error = EINVAL;
	if (current_task() == kernel_task && rootvnode && vnode_mount(rootvnode)) {
		if (r->role == KERNEL_MOUNT_DATAVOL) error = ice_data_mount();
		else if (r->role == KERNEL_MOUNT_VMVOL) error = ice_vm_mount();
	}
	printf("[Iceland] APFS kernel worker role=%u error=%d\n", r->role, error);
	lck_mtx_lock(&r->lock);
	r->error = error;
	r->done = true;
	wakeup(&r->done);
	lck_mtx_unlock(&r->lock);
	thread_terminate(current_thread());
}

static __attribute__((noinline)) int
ice_role_start(uint32_t role)
{
	struct ice_role_request request = { .role = role, .error = EAGAIN };
	thread_t helper = THREAD_NULL;
	lck_mtx_init(&request.lock, &proc_lck_grp, LCK_ATTR_NULL);
	if (kernel_thread_start(ice_role_worker, &request, &helper) == KERN_SUCCESS) {
		thread_deallocate(helper);
		lck_mtx_lock(&request.lock);
		while (!request.done) {
			(void)msleep(&request.done, &request.lock, PVFS, "ice_role", NULL);
		}
		lck_mtx_unlock(&request.lock);
	}
	lck_mtx_destroy(&request.lock, &proc_lck_grp);
	return request.error;
}

"""

VM_CALL = """int error = kernel_mount("apfs", NULLVP, NULLVP, path, vnode_mount(rootvnode), 0,
	    MNT_NOFOLLOW | MNT_NOSUID | MNT_NODEV | MNT_NOEXEC | MNT_DONTBROWSE,
	    KERNEL_MOUNT_VMVOL, vfs_context_current());"""


def transform(data):
    if type(data) is not bytes or hashlib.sha256(data).hexdigest() != SOURCE:
        raise ValueError('unexpected timed Data mount input')
    text = data.decode()
    start = text.index('native_owner_macos_data_prepare(proc_t')
    end = text.index('load_init_program_at_path(proc_t', start)
    body = text[start:end]
    # Remove the user mount argument block only in the active macOS path.
    # Keep both device checks, the firmlinks and VM sequencing intact.
    first = body.index('\tuint8_t payload[0x150]')
    limit = body.index('\tif (error) goto done;', body.index('error = vnode_lookup(NATIVE_OWNER_DATA_MOUNT_POINT'))
    body = body[:first] + MOUNT + body[limit:]
    check = '\tmount_t data_mount = vnode_mount(data_root);'
    body = once(body, check, '\terror = ice_trial_update(p, scratch, data_root, root, device, device_path, ICE_DATA_ROLE);\n'
                '\tif (error) goto done;\n' + check)
    body = once(body, '\tif (!error) error = ice_vm(root, device);',
                '\tif (!error) {\n\t\tnative_owner_data_stage = 6;\n'
                '\t\terror = ice_vm(root, device);\n\t}')
    # A failed mount is terminal in this diagnostic kernel. Keep every
    # failure off the path to timer cancellation and launchd.
    stop = 'ice_role_failed(data_root, error);'
    body = body.replace('goto done;', stop)
    body = once(body, '\ndone:\n', '\n')
    # Stop on mount, firmlink and recheck failures. The two addon
    # procedures return void and cannot alter the local error code.
    prefix, tail = body.split('if (!error) native_owner_data_stage = 5;', 1)
    prefix = prefix.replace('if (!error) ', 'if (error) ' + stop + '\n\t')
    tail = once(tail, 'if (!error) native_gpu_addon_release();',
                'if (error) ' + stop + '\n\tnative_gpu_addon_release();')
    body = (prefix + 'if (error) ' + stop + '\n\tnative_owner_data_stage = 5;' +
            tail.replace('if (!error) ', ''))
    # Only numeric failure information, even before launchd is running.
    text = text[:start] + body + text[end:]
    # Publish the manifest only on the explicit, fully checked success
    # path. Retain the failure checkpoint before the diagnostic reset.
    text = once(text, 'if (!error && cache_authorized && root_recheck &&\n\t    !native_owner_publish_boot_manifest(',
                r'''if (error || !cache_authorized || !root_recheck) {
		native_owner_cache_authorized = 0;
		native_owner_cache_status = error ? error : EAUTH;
		native_owner_cache_checkpoint(native_owner_cache_status, 0);
		panic("RAM Preboot verification failed: %d", native_owner_cache_status);
	}
	if (!native_owner_publish_boot_manifest(''')
    marker = 'static int\nice_vm(dev_t root, dev_t data)'
    first = text.index('static bool\nice_mounted(vnode_t')
    identity = text[first:text.index('\n}', first)+2]
    identity = once(identity, 'ice_mounted(', 'ice_readonly_member(')
    identity = once(identity, '((vfs_flags(mp) & MNT_RDONLY) != 0) != immutable',
                    'immutable || !(vfs_flags(mp) & MNT_RDONLY)')
    text = once(text, marker, identity + '\n' + UPDATE + FAILURE + WORKER + marker)
    text = once(text, marker, 'static __attribute__((noinline)) int\n'
                'ice_vm(dev_t root, dev_t data, proc_t p, user_addr_t scratch)')
    text = once(text, 'error = ice_vm(root, device);', 'error = ice_vm(root, device, p, scratch);')
    vm_check = '\tif (!error && (!ice_mounted(vm, root, selected, ICE_VM_UUID, ICE_VM_ROLE) ||'
    text = once(text, vm_check,
                '\tif (!error) error = ice_trial_update(p, scratch, vm, root, selected, disk, ICE_VM_ROLE);\n' + vm_check)
    text = once(text, VM_CALL, 'int error = ice_role_start(KERNEL_MOUNT_VMVOL);')
    return once(text, 'panic("offline scratch Data mount failed: %d", data_error);',
                'panic("RAM Data setup failed: %d stage=%d", data_error, native_owner_data_stage);').encode()
