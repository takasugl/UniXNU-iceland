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
    body = once(body, '\tif (!error) error = ice_vm(root, device);',
                '\tif (!error) {\n\t\tnative_owner_data_stage = 6;\n'
                '\t\terror = ice_vm(root, device);\n\t}')
    # Only numeric failure information, even before launchd is running.
    text = text[:start] + body + text[end:]
    marker = 'static int\nice_vm(dev_t root, dev_t data)'
    text = once(text, marker, WORKER + marker)
    text = once(text, VM_CALL, 'int error = ice_role_start(KERNEL_MOUNT_VMVOL);')
    return once(text, 'panic("offline scratch Data mount failed: %d", data_error);',
                'panic("RAM Data setup failed: %d stage=%d", data_error, native_owner_data_stage);').encode()
