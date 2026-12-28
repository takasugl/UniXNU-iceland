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
	error = kernel_mount("apfs", NULLVP, NULLVP, NATIVE_OWNER_DATA_MOUNT_POINT,
	    vnode_mount(rootvnode), 0, MNT_NOFOLLOW | MNT_DONTBROWSE,
	    KERNEL_MOUNT_DATAVOL, vfs_context_kernel());
	if (error) goto done;
	native_owner_data_stage = 3;
	error = vnode_lookup(NATIVE_OWNER_DATA_MOUNT_POINT, VNODE_LOOKUP_NOFOLLOW, &data_root, vfs_context_current());
"""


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
    # PID 1 is executing load_init_program. Only the two internal APFS
    # mount-by-role operations require the kernel VFS context. Leave the
    # lookups, validation and firmlinks in their original context.
    text = once(text, 'KERNEL_MOUNT_VMVOL, vfs_context_current());',
                'KERNEL_MOUNT_VMVOL, vfs_context_kernel());')
    return once(text, 'panic("offline scratch Data mount failed: %d", data_error);',
                'panic("RAM Data setup failed: %d stage=%d", data_error, native_owner_data_stage);').encode()
