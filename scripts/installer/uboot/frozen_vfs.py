# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Additional live System vetoes for the disposable plus37 VFS object.

Only the pinned in-memory source can be transformed. Original XNU licence
and all original authorization decisions remain in the caller's private copy.
"""
import hashlib
from pathlib import Path

VFS = Path('.cache/xnu-work/bsd/vfs/vfs_syscalls.c')
RECIPE = Path('build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/vfs_syscalls.o.json')
VFS_PIN = '611c791a79152582812da21380c9b885d4a94f33fd4ecf4ab789b2284f14b21b'
RECIPE_PIN = '4ec87171ef24ab5515e5782442c819c7442dce92c51b16fd2c43141ea6d7f9d4'
CALLS = ('iceland_check_system_root', 'vfs_rootvnode', 'native_owner_root_selected_device',
         'native_owner_root_mount_device', 'native_owner_root_accepted')

LIVE = b'''
/* Run the same live System role check as the root mount decision. Take a
 * root iocount without holding the registry or root lock across the check.
 * After opening, the actual file must belong to that exact root mount. */
extern int iceland_check_system_root(vnode_t, dev_t, dev_t);
static bool
iceland_live_system_mount(mount_t expected, dev_t device)
{
	extern volatile int native_owner_root_accepted;
	extern volatile dev_t native_owner_root_selected_device;
	extern volatile dev_t native_owner_root_mount_device;
	dev_t selected = native_owner_root_selected_device;
	if (device == NODEV || selected != device || device != native_owner_root_mount_device ||
	    native_owner_root_accepted != 1) return false;
	vnode_t current_root = vfs_rootvnode();
	if (!current_root) return false;
	bool valid = (!expected || vnode_mount(current_root) == expected) &&
	    iceland_check_system_root(current_root, selected, device) == 1;
	if (valid) {
		lck_rw_lock_shared(&rootvnode_rw_lock);
		valid = current_root == rootvnode && native_owner_root_accepted == 1 &&
		    native_owner_root_selected_device == selected && native_owner_root_mount_device == device;
		lck_rw_unlock_shared(&rootvnode_rw_lock);
	}
	vnode_put(current_root);
	return valid;
}

'''
BEFORE = b'''	if (!iceland_live_system_mount(NULL, native_owner_root_mount_device)) {
		return EAUTH;
	}
'''
AFTER = b'''		if (owner) {
			owner = mp && iceland_live_system_mount(mp, vnode_specrdev(devvp));
		}
'''


def transform(source: bytes) -> bytes:
    """Insert two mandatory checks, preserving original code and cleanup."""
    if type(source) is not bytes or hashlib.sha256(source).hexdigest() != VFS_PIN:
        raise ValueError('unrecognized plus37 vfs_syscalls.c')
    lines = source.splitlines(keepends=True)
    if (lines[5401] != b'volatile int native_owner_root_authenticated_opens = 0;\n' or
            lines[5410] != b'\tint fd = -1;\n' or lines[5422] != b'\t\tif (devvp) {\n'):
        raise ValueError('unexpected VFS insertion points')
    lines.insert(5422, AFTER)
    lines.insert(5410, BEFORE)
    lines.insert(5401, LIVE)
    return b''.join(lines)
