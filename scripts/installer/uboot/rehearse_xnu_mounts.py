# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compile a disposable plus37 mount trial. Never boots or installs.

Run on the local Mac with the original generated tree. Partially link root
authentication, owner mounts and publication of the owner manifest. Supplying
a private map and its independent digest also pairs those units with the
local read-only storage audit. Never produces a linked kernel. The caller
supplies trusted XNU headers and Xcode. Pin all four sources and recipes.
Reference for Preboot and dyld: yzddmr6/onepluspad-2pro-macos v0.16.0.
The original XNU licence remains applicable to the private transformed copy.

The extra storage verifier is a mandatory, deliberately unresolved symbol.
Its eventual implementation must authenticate the complete live volume set,
including the shared container metadata, across the entire mount lifetime.
Neither matching an IOMedia UUID nor checking a sparse seed grants trust.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import uuid

import build_volume_audit as audit
import frozen_vfs as vfs


XNU = Path('.cache/xnu-work')
EXEC = XNU / 'bsd/kern/kern_exec.c'
ROOT = XNU / 'bsd/kern/bsd_init.c'
MANIFEST = XNU / 'iokit/bsddev/IOKitBSDInit.cpp'
OBJ = Path('build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT')
IOOBJ = OBJ.parents[1] / 'iokit/DEVELOPMENT'
OWNER = Path('build/xnu/owner-data-volume.h')
RECIPE = OBJ / 'kern_exec.o.json'
RECIPES = {EXEC: RECIPE, ROOT: OBJ / 'bsd_init.o.json', MANIFEST: IOOBJ / 'IOKitBSDInit.cpo.json',
           vfs.VFS: vfs.RECIPE}
BIN = Path('/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin')
PINS = {
    EXEC: '17d8b1ef76d66e06f41be5fab80491e0ff0e1b5c978de9527bf144cdaab6ef5e',
    OWNER: '891ac8d6fffa760f661382726320c2e32130bc11dfc79e9c669ce23f39b5763b',
    RECIPE: '48fb0a9a48e46d86912c32384ac88db72344de98c4a9761bb3efcd1f80dc02e8',
    OBJ / 'meta_features.h': '33310fe5e8362141f07fb1b64689b1b435fc3fe4ba0a887ffd961ec81926829f',
    ROOT: '120df8581b28aebe115be3a90dd2813c8815b26eb3de2857648976d929b6d9bc',
    RECIPES[ROOT]: 'e23144c81af72f04b4e19cba7b4497fbc3d7952fd0be67e5aec680eb35f91d3b',
    RECIPES[MANIFEST]: '325c890573637892b61b88636c848dfe8794d4422dad470a11483d93fa22651d',
    IOOBJ / 'meta_features.h': 'd157200a4e0481e11d6b148a049da72ade3206a14c6b77e0c69661c78f2c00b8',
    XNU / 'bsd/vm/vm_unix.c': '0a9425b5a1a61140fef995c63dad014ffa351dfef3a06aa22adbbab6c72e2963',
    vfs.VFS: vfs.VFS_PIN,
    vfs.RECIPE: vfs.RECIPE_PIN,
    MANIFEST: '5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd',
}
REQUIRED = ('iceland_verified_apfs_role', 'iceland_observed_apfs_role', 'native_verified_block_volume_device',
            'native_verified_block_root_authorized', 'native_owner_publish_boot_manifest',
            'native_ram_block_volume_seed', 'vfs_getattr', 'vfs_devvp', 'kernel_mount',
            'vfs_isswapmount', 'vfs_setmntsystem', 'vnode_lookup', 'vnode_getfirmlink', 'mount')
ROOT_CALLS = ('VNOP_IOCTL', 'native_verified_block_root_authorized', 'vfs_devvp', 'panic')
ROOT_DEFS = ('native_owner_root_checkpoint', 'native_owner_root_accepted_checkpoint')
MANIFEST_CALLS = ('native_verified_block_manifest_sha384', 'SHA384_Init', 'SHA384_Update', 'SHA384_Final')
MANIFEST_DEFS = ('native_owner_publish_boot_manifest', 'IOGetBootManifestHash')
ROOT_GUARD = ('iceland_check_system_root',)
CHAIN_DEFS = ROOT_DEFS + MANIFEST_DEFS + ROOT_GUARD
STORAGE = ('iceland_observed_apfs_role', 'native_verified_block_volume_device',
           'native_verified_block_root_authorized', 'native_verified_block_manifest_sha384',
           'native_ram_block_volume_seed')
CHAIN_CALLS = ('iceland_verified_apfs_role', 'VNOP_IOCTL') + STORAGE
PAIRED = CHAIN_DEFS + STORAGE + ('iceland_forget_media', 'iceland_system_resume')
UNRESOLVED = ('iceland_verified_apfs_role', 'VNOP_IOCTL', 'opd_ufs_unixnu_init',
              'opd_ufs_unixnu_gpt_check', 'opd_ufs_unixnu_read')


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _check(name, data):
    _require(hashlib.sha256(data).hexdigest() == PINS[name], 'unrecognized plus37 input: ' + str(name))
    return data


def _input(tree, name):
    p = tree / name
    st = p.lstat()
    _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size < 2**21
             and p.resolve(strict=True) == p, 'expected an original regular input')
    data = p.read_bytes()
    if name in RECIPES.values():
        data = data.replace(os.fsencode(tree), b'TREE')
    return _check(name, data)


def _header(owner):
    # Exact volume names match iceland_volume.py's builder. They are selectors
    # only. The storage claim and the mounted APFS f_uuid are checked separately.
    old = _check(OWNER, owner).decode().splitlines()
    lines = [s for s in old if s.startswith(('#define XNU_OWNER_DATA_', '#define XNU_OWNER_ROOT_'))]
    for name in ('Preboot', 'VM'):
        key = str(uuid.uuid5(uuid.NAMESPACE_DNS, 'iceland.opd2513.' + name)).upper()
        lines.append(f'#define ICE_{name.upper()}_UUID "{key}"')
    seed = hashlib.sha256(b'SHNGSEED2' + (299 << 30).to_bytes(8, 'little')).digest()
    lines.append('#define ICE_EMPTY_SEED {' + ','.join(map(str, seed)) + '}')
    return '\n'.join(lines) + '\n'


ROOT_CHECK = '''				extern int iceland_check_system_root(vnode_t, dev_t, dev_t);
				int owner = readonly && device_vnode && device == rootdev && device != NODEV &&
				    native_verified_block_root_authorized(device) == 1 &&
				    iceland_check_system_root(rootvnode, rootdev, device) == 1;
'''


GATES = r'''
#include <uuid/uuid.h>
#if !XNU_TARGET_OS_OSX || !CONFIG_MOUNT_VM || !CONFIG_CSR || !XNU_NATIVE_RAM_BLOCK || \
    !XNU_OWNER_CACHE_MOUNT || !XNU_OWNER_CACHE_STARTUP || !XNU_OWNER_BOOT_MANIFEST || \
    !XNU_OWNER_DATA_MOUNT || XNU_OWNER_UNION_SYSTEMOS || XNU_OWNER_CRYPTEX_FILES || \
    defined(XNU_OWNER_APP_VOLUME_UUID) || defined(XNU_OWNER_CACHE_VOLUME_UUID)
#error Wrong settings for the OPD2513 unified mount trial
#endif
#define ICE_PREBOOT "/System/Volumes/Preboot"
#define ICE_CACHE "/Cryptexes/OS/System/Library/dyld"
#define ICE_VM "/System/Volumes/VM"
enum { ICE_SYSTEM_ROLE = 1, ICE_VM_ROLE = 8, ICE_PREBOOT_ROLE = 16, ICE_DATA_ROLE = 64 };

/* Strong, currently absent. Exactly 1 means a unique, authenticated role on
 * the same live main container as root, the expected System/Data group, the
 * signed System and Preboot contents (including BOTH cryptexes), and enforced
 * lifetime protection of all metadata needed to maintain those bindings.
 * Data and VM are mutable. Neither can grant read-only root authority. */
extern int iceland_verified_apfs_role(dev_t root, dev_t target, const char *uuid, uint32_t role);
extern int iceland_observed_apfs_role(dev_t root, dev_t target, const char *uuid, uint32_t role);

static bool
ice_role(dev_t root, dev_t target, const char *identifier, uint32_t role)
{
	return root != NODEV && target != NODEV && ((target == root) == (role == ICE_SYSTEM_ROLE)) &&
	    iceland_observed_apfs_role(root, target, identifier, role) == 1 &&
	    iceland_verified_apfs_role(root, target, identifier, role) == 1;
}

static bool
ice_device(const char *path, dev_t expected)
{
	vnode_t node = NULLVP;
	if (strncmp(path, "/dev/", 5) || !path[5] || strchr(path + 5, '/') ||
	    vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW_ANY, &node, vfs_context_current())) return false;
	bool ok = vnode_vtype(node) == VBLK && expected != NODEV && vnode_specrdev(node) == expected;
	vnode_put(node);
	return ok;
}

static bool
ice_mounted(vnode_t vp, dev_t root, dev_t expected, const char *identifier, uint32_t role)
{
	if (!vp || !vnode_isvroot(vp) || vnode_vtype(vp) != VDIR) return false;
	mount_t mp = vnode_mount(vp);
	bool immutable = role == ICE_SYSTEM_ROLE || role == ICE_PREBOOT_ROLE;
	if (!mp || (mp->mnt_flag & MNT_UNION) || strcmp(vfs_statfs(mp)->f_fstypename, "apfs") ||
	    ((vfs_flags(mp) & MNT_RDONLY) != 0) != immutable) return false;
	vnode_t node = vfs_devvp(mp);
	if (!node) return false;
	dev_t actual = vnode_specrdev(node);
	vnode_put(node);
	struct vfs_attr attrs;
	VFSATTR_INIT(&attrs);
	VFSATTR_WANTED(&attrs, f_uuid);
	if (actual != expected || vfs_getattr(mp, &attrs, vfs_context_current()) ||
	    !VFSATTR_IS_SUPPORTED(&attrs, f_uuid)) return false;
	uuid_string_t name;
	uuid_unparse_upper(attrs.f_uuid, name);
	return !strcmp(identifier, name) && ice_role(root, actual, name, role) &&
	    (!immutable || native_verified_block_root_authorized(actual) == 1);
}

/* Additional veto for the owner decision in bsd_init. Require the live
 * mounted System volume, not merely a device with a trusted manifest. */
int iceland_check_system_root(vnode_t, dev_t, dev_t);
int
iceland_check_system_root(vnode_t vp, dev_t selected, dev_t actual)
{
	return selected != NODEV && selected == actual &&
	    ice_mounted(vp, selected, actual, XNU_OWNER_ROOT_VOLUME_UUID, ICE_SYSTEM_ROLE);
}

static bool
ice_file(mount_t mp, const char *path, const char *alias)
{
	vnode_t file = NULLVP, link = NULLVP;
	off_t bytes = 0;
	vfs_context_t ctx = vfs_context_current();
	bool ok = !vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &file, ctx) && vnode_mount(file) == mp &&
	    vnode_vtype(file) == VREG && !vnode_size(file, &bytes, ctx) && bytes > 0 &&
	    !vnode_lookup(alias, 0, &link, ctx) && link == file;
	if (link) vnode_put(link);
	if (file) vnode_put(file);
	return ok;
}

static bool
ice_cryptexes(mount_t mp)
{
	return ice_file(mp, ICE_PREBOOT ICE_CACHE "/dyld_shared_cache_arm64e",
	    "/System" ICE_CACHE "/dyld_shared_cache_arm64e") &&
	    ice_file(mp, ICE_PREBOOT "/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
	    "/System/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari");
}
'''


WRITABLE = r'''
static bool
ice_seed(uint64_t base, uint64_t bytes, const uint8_t digest[32])
{
	static const uint8_t seed[32] = ICE_EMPTY_SEED;
	return !base && bytes == (UINT64_C(299) << 30) && !memcmp(seed, digest, sizeof(seed));
}

static int
ice_vm(dev_t root, dev_t data)
{
	char path[] = ICE_VM;
	char disk[64] = {0};
	uint64_t base = 0, bytes = 0;
	uint8_t digest[32];
	dev_t selected = NODEV;
	vnode_t vm = NULLVP;
	if (!native_ram_block_volume_seed(ICE_VM_UUID, &selected, disk, sizeof(disk), &base, &bytes, digest) ||
	    !ice_seed(base, bytes, digest) || !ice_device(disk, selected) ||
	    data == selected || selected == native_owner_cache_selected_device ||
	    !ice_role(root, selected, ICE_VM_UUID, ICE_VM_ROLE)) return EAUTH;
	/* APFS selects the unique VM volume of this authenticated root. The VFS
	 * role path also marks it MNTK_SYSTEM and MNTK_SWAP_MOUNT. */
	int error = kernel_mount("apfs", NULLVP, NULLVP, path, vnode_mount(rootvnode), 0,
	    MNT_NOFOLLOW | MNT_NOSUID | MNT_NODEV | MNT_NOEXEC | MNT_DONTBROWSE,
	    KERNEL_MOUNT_VMVOL, vfs_context_current());
	if (!error) error = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &vm, vfs_context_current());
	if (!error && (!ice_mounted(vm, root, selected, ICE_VM_UUID, ICE_VM_ROLE) ||
	    !vfs_isswapmount(vnode_mount(vm)))) error = EAUTH;
	if (vm) vnode_put(vm);
	return error;
}

static bool
ice_recheck(dev_t root)
{
	vnode_t preboot = NULLVP;
	if (native_owner_cache_original_root != (uintptr_t)rootvnode ||
	    !ice_mounted(rootvnode, root, root, XNU_OWNER_ROOT_VOLUME_UUID, ICE_SYSTEM_ROLE) ||
	    vnode_lookup(ICE_PREBOOT, VNODE_LOOKUP_NOFOLLOW, &preboot, vfs_context_current())) return false;
	mount_t mp = vnode_mount(preboot);
	bool ok = ice_mounted(preboot, root, native_owner_cache_selected_device, ICE_PREBOOT_UUID, ICE_PREBOOT_ROLE) &&
	    ice_cryptexes(mp) &&
	    ice_file(mp, ICE_PREBOOT "/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist",
	    "/Applications/Safari.app/Contents/Info.plist") &&
	    ice_file(mp, ICE_PREBOOT "/Cryptexes/OS/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist",
	    "/System/Cryptexes/OS/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Resources/Info.plist");
	vnode_put(preboot);
	return ok;
}
'''


LINK_POLICY = r'''
/* Fixed 26C5035r profile. No absolute target or cross-directory alias. */
static bool
ice_link_path(const char *source, const char *relative)
{
	if (source[0] != '/' || strcmp(source + 1, relative)) return false;
	for (const char *p = relative; ; ) {
		const char *next = strchr(p, '/');
		size_t n = next ? (size_t)(next - p) : strlen(p);
		if (!n || (n == 1 && p[0] == '.') || (n == 2 && p[0] == '.' && p[1] == '.')) return false;
		if (!next) break;
		p = next + 1;
	}
	return true;
}

static bool
ice_optional_source(const char *path, int lookup_error)
{
	return lookup_error == ENOENT && !strcmp(path, "/AppleInternal");
}
'''


FIRMLINK = r'''
		/* Resolve the source on System itself even if APFS has already
		 * paired the directories. Never retarget an existing firmlink. */
		struct nameidata nd;
		NDINIT(&nd, LOOKUP, OP_LOOKUP, CN_FIRMLINK_NOFOLLOW | NOCACHE, UIO_SYSSPACE,
		    CAST_USER_ADDR_T(line), ctx);
		nd.ni_flag |= NAMEI_NOFOLLOW_ANY;
		int result = namei(&nd);
		if (ice_optional_source(line, result)) { skipped++; continue; }
		if (!result) {
			source = nd.ni_vp;
			nameidone(&nd);
			result = vnode_lookup(target_path, VNODE_LOOKUP_NOFOLLOW_ANY, &target, ctx);
		}
		if (!result && (vnode_vtype(source) != VDIR || vnode_vtype(target) != VDIR ||
		    vnode_mount(source) != vnode_mount(rootvnode) || vnode_mount(target) != data_mount ||
		    vnode_mount(source) == vnode_mount(target) || vnode_isvroot(target))) result = EAUTH;
		if (!result) {
			vnode_t linked_dir = NULLVP;
			result = vnode_getfirmlink(source, &linked_dir);
			if (result == ENODEV) {
				result = vnode_setasfirmlink(source, target);
				if (!result) result = vnode_getfirmlink(source, &linked_dir);
			}
			if (result || linked_dir != target) result = EAUTH;
			if (linked_dir) vnode_put(linked_dir);
		}
'''


def transform(source):
    """Use inclusive line numbers of exactly one pinned translation unit."""
    lines = _check(EXEC, source).decode().splitlines(keepends=True)
    edits = [
        (8072, 8071, 'extern int native_verified_block_root_authorized(dev_t);\n' + GATES + LINK_POLICY),
        (8080, 8084, 'static dev_t ice_root_device = NODEV;\n'),
        (8094, 8094, ''),
        (8108, 8122, '''
	const char *volume = ICE_PREBOOT_UUID;
	const char *mountpoint = ICE_PREBOOT;
	const char *environment = "DYLD_SHARED_CACHE_DIR=" ICE_PREBOOT ICE_CACHE;
	uint32_t shim = 0;
	if ((dyld_flags & UINT64_C(8)) ||
	    (PE_parse_boot_argn("apfs-boot-shim", &shim, sizeof(shim)) && shim)) return EAUTH;
'''),
        (8138, 8145, lines[8143-1]),  # one launchd environment variable
        (8149, 8151, '\trequest.flags |= MNT_NOFOLLOW | MNT_DONTBROWSE;\n'),
        (8155, 8155, '''
	if (!root_authorized || !ice_mounted(rootvnode, root_device, root_device,
	    XNU_OWNER_ROOT_VOLUME_UUID, ICE_SYSTEM_ROLE)) goto done;
'''),
        (8159, 8158, '''
	if (!ice_device(device_path, selected) ||
	    !ice_role(root_device, selected, volume, ICE_PREBOOT_ROLE)) goto done;
'''),
        (8188, 8191, ''),
        (8194, 8196, '''
	cache_authorized = cache_authorized && rootvnode == original_os_root &&
	    ice_mounted(mounted_root, root_device, selected, volume, ICE_PREBOOT_ROLE) && ice_cryptexes(cache_mount);
'''),
        (8199, 8199, '\tvfs_setmntsystem(cache_mount);\n'),
        (8202, 8204, ''),
        (8206, 8208, ''),
        (8213, 8212, '''
	root_recheck = root_recheck && rootvnode == original_os_root &&
	    ice_mounted(rootvnode, root_device, root_device, XNU_OWNER_ROOT_VOLUME_UUID, ICE_SYSTEM_ROLE);
'''),
        (8220, 8228, '\tif (error) cache_authorized = 0;\n\telse ice_root_device = root_device;\n'),
        (8456, 8478, ''),  # leave Hardware to the original apfs_boot_util
        (9223, 9229, ''),
        (9237, 9237, 'native_owner_data_firmlinks(vfs_context_t ctx, mount_t data_mount)\n'),
        (9246, 9245, '''
	if (vnode_mount(list) != vnode_mount(rootvnode) || vnode_vtype(list) != VREG) { error = EAUTH; goto done; }
'''),
        (9259, 9259, '\t\tif (!relative) { error = EAUTH; goto done; }\n'),
        (9261, 9260, '\t\tif (!ice_link_path(line, relative)) { error = EAUTH; goto done; }\n'),
        (9262, 9262, lines[9261].replace('skipped++; continue;', 'error = ENAMETOOLONG; goto done;')),
        (9264, 9268, FIRMLINK),
        (9271, 9276, '\t\tif (result) { error = result; goto done; }\n'),
        (9280, 9280, '\tif (!has_private || skipped > 1 || linked + skipped != 19) error = EAUTH;\n'),
        (9292, 9443, WRITABLE),
        (9594, 9620, ''),  # drop apfs_boot_util overlay
        (9669, 9669, '\tchar device_path[64] = {0};\n'),
        (9674, 9682, '''
#else
#error The original NativeRamBlock seed check is mandatory
#endif
	dev_t root = ice_root_device;
	if (!native_owner_cache_authorized || !ice_seed(base, size, native_owner_data_seed_sha256) ||
	    !ice_device(device_path, device) || device == native_owner_cache_selected_device ||
	    !ice_role(root, device, XNU_OWNER_DATA_VOLUME_UUID, ICE_DATA_ROLE)) { error = EAUTH; goto done; }
'''),
        (9703, 9702, '\trequest.flags |= MNT_NOFOLLOW | MNT_DONTBROWSE;\n'),
        (9717, 9718, '''
	if (!error && !ice_mounted(data_root, root, device, XNU_OWNER_DATA_VOLUME_UUID, ICE_DATA_ROLE)) error = EAUTH;
	if (!error) {
		vfs_setmntsystem(data_mount);
		native_owner_data_stage = 4;
		error = native_owner_data_firmlinks(vfs_context_current(), data_mount);
	}
	if (!error) error = ice_vm(root, device);
	if (!error && !ice_recheck(root)) error = EAUTH;
'''),
        (9725, 9730, ''),
        (9733, 9733, '\tif (!error && !ice_recheck(root)) error = EAUTH;\n'),
        (9886, 9889, ''.join(lines[9885:9889]).replace('SystemOS', 'Preboot')),
        (9934, 9934, ''),  # Omit the pre-launchd UFS log flush from this read-only trial only.
    ]
    for start, stop, text in reversed(edits):
        lines[start-1:stop] = [text]
    return ''.join(lines)


def _root_source(source):
    # This private trial must never flush board logs or request a reset.
    # Preserve the Apple path and require a stricter owner decision.
    lines = _check(ROOT, source).splitlines(keepends=True)
    _require(lines[1097].strip() == b'int owner = readonly && device_vnode && '
             b'native_verified_block_root_authorized(device);', 'unexpected root decision')
    lines[1097] = ROOT_CHECK.encode()
    del lines[1032]  # post-mount UFS breadcrumb
    del lines[1029]  # pre-mount UFS breadcrumb
    del lines[787:791]  # early board checkpoint
    return b''.join(lines)


def _arguments(tree, recipe, work, unified, source=EXEC):
    # Parse only AFTER checking every byte of the normalized recipe. Substitute
    # paths after parsing so spaces or quotes can never introduce new options.
    name = RECIPES[source]
    item = json.loads(_check(name, recipe).decode().strip().removesuffix(','))
    args = item['arguments']
    prefix = [str(BIN / 'clang'), '-xc++' if source == MANIFEST else '-xc',
              'TREE/' + str(source), '-o', name.stem]
    if source == MANIFEST:
        prefix.append('--driver-mode=g++')
    prefix.append('-c')
    _require(args[:len(prefix)] == prefix and item['directory'] == 'TREE/' + str(name.parent)
             and item['output'] == name.stem, 'unexpected compiler or output')
    replacements = {'TREE/' + str(source): source.name, '.': str(tree / name.parent)}
    if source == EXEC:
        replacements['TREE/' + str(OWNER)] = str(work / OWNER.name)
        if unified:
            replacements['XNU_OWNER_UNION_SYSTEMOS=1'] = 'XNU_OWNER_UNION_SYSTEMOS=0'
    expanded = [s.replace('TREE/', str(tree) + '/') for s in args]
    for key, value in replacements.items():
        _require(args.count(key) == 1, 'compile recipe ambiguity')
        expanded[args.index(key)] = value
    return expanded + ['-iquote', str(tree / source.parent)]


def _check_symbols(lines, required=REQUIRED, defined=()):
    # Require each dependency and provider exactly once. Reject weak,
    # private or duplicate names even if there is a correct entry too.
    symbols = {}
    for line in lines.splitlines():
        if line.strip():
            symbols.setdefault(line.split()[-1], []).append(line.strip())
    for name in required + defined:
        matches = symbols.get('_'+name, [])
        _require(len(matches) == 1, 'missing or ambiguous symbol: '+name)
        if name in defined:
            _require(re.fullmatch(r'[0-9a-fA-F]{16} \(__TEXT,__text\) external _'+name, matches[0]),
                     'missing provider: '+name)
        else:
            _require(matches[0] == '(undefined) external _'+name, 'unexpected substitute: '+name)
    return symbols


def _settings(work):
    return dict(cwd=work, env={'PATH': '/usr/bin:/bin', 'TMPDIR': str(work),
                               'HOME': str(work), 'LC_ALL': 'C'},
                stdin=subprocess.DEVNULL, timeout=90)


def _object(work, name):
    obj = (work / name).read_bytes()
    _require(obj[:16] == bytes.fromhex('cffaedfe0c000001020000c001000000'), 'expected arm64e object')
    return obj


def _symbols(work, name):
    return subprocess.check_output([BIN / 'nm', '-m', name], text=True, **_settings(work))


def _compile(tree, inputs, work, unified, *, mount_timeout=False, journal=False, trace_bsd=False, data_by_role=False, post_mount=False, pid1=False, query=False, early_manifest=False):
    work.mkdir(mode=0o700)
    (work / OWNER.name).write_bytes(_header(inputs[OWNER]).encode() if unified else inputs[OWNER])
    diagnostics = []
    for source, recipe in RECIPES.items():
        data = _check(source, inputs[source])
        if unified and source == EXEC:
            data = transform(data).encode()
        elif unified and source == ROOT:
            data = _root_source(data)
        elif unified and source == vfs.VFS:
            data = vfs.transform(data)
        if unified and mount_timeout and source in (EXEC, ROOT, MANIFEST):
            import trial_timeout
            data = trial_timeout.instrument(source.name, data)
            if early_manifest and source == MANIFEST:
                import trial_manifest
                data = trial_manifest.transform(data)
            if journal and source in (ROOT, EXEC):
                import build_trial_log
                data = build_trial_log.mount_stages(source.name, data)
                if data_by_role and source == EXEC:
                    import trial_data_role
                    data = trial_data_role.transform(data)
                    if post_mount:
                        import trial_post
                        data = trial_post.transform(data)
                        if pid1:
                            import trial_pid1
                            data = trial_pid1.transform(data)
                            if query:
                                import trial_query
                                data = trial_query.instrument('kern_exec', data)
                if trace_bsd and source == ROOT:
                    data = build_trial_log.trace_bsd_init(data)
        (work / source.name).write_bytes(data)
        args = _arguments(tree, inputs[recipe], work, unified, source)
        run = subprocess.run(args, stderr=subprocess.PIPE, text=True, **_settings(work))
        if run.returncode:
            raise ValueError('arm64e compilation failed for ' + source.name + ': ' + run.stderr[-2048:])
        _object(work, recipe.stem)
        if source == ROOT:
            _check_symbols(_symbols(work, recipe.stem), ROOT_CALLS + (ROOT_GUARD if unified else ()), ROOT_DEFS)
        elif source == MANIFEST:
            _check_symbols(_symbols(work, recipe.stem), MANIFEST_CALLS, MANIFEST_DEFS)
        elif unified and source == vfs.VFS:
            _check_symbols(_symbols(work, recipe.stem), vfs.CALLS)
        elif unified:
            _check_symbols(_symbols(work, recipe.stem), REQUIRED, ROOT_GUARD)
        # Keep warnings separated by unit. Ignore line-number shifts only.
        lines = run.stderr.splitlines()
        diagnostics.extend((source.name, re.sub(r':\d+:(\d+: warning:)', r':\1', line),
                            re.sub(r'^\s*\d+ \| ', '', lines[i+1])
                            if i+1 < len(lines) and ' | ' in lines[i+1] else '')
                           for i, line in enumerate(lines) if 'warning:' in line)
    return diagnostics


def check_chain(lines):
    symbols = _check_symbols(lines, CHAIN_CALLS, CHAIN_DEFS)
    _require(not any(s.startswith(('_opd_', '_opd2513_')) for s in symbols)
             and '_iceland_create_ufs_window' not in symbols, 'unexpected board hook in XNU trial')


def check_pair(lines):
    # The legacy native_verified functions still only understand old windows.
    # A successful partial link cannot authenticate any unified volume.
    symbols = _check_symbols(lines, UNRESOLVED, PAIRED)
    audit.check_symbols('\n'.join(symbols))


def _link(trial, output, *objects):
    subprocess.run([BIN / 'ld', '-r', '-arch', 'arm64e', '-platform_version', 'ios', '27.0', '27.0',
                    '-o', output, *objects], check=True, **_settings(trial))
    return _object(trial, output)


def _pair(tree, work, mapping, pin):
    archive = work / 'StorageAudit.a'
    audit.build(tree, Path(mapping), pin, archive)
    trial = work / 'trial'
    obj = _link(trial, 'pair.o', 'chain.o', '-force_load', archive)
    _require(audit.read_map(Path(mapping), pin) in obj, 'wrong audit map')
    check_pair(_symbols(trial, 'pair.o'))


def compile_chain(tree, work, *, mount_timeout=False, journal=False, trace_bsd=False, data_by_role=False, post_mount=False, pid1=False, query=False, early_manifest=False):
    _require(type(early_manifest) is bool and (not early_manifest or query is True),
             'early manifest requires a timed query trial')
    _require(type(query) is bool and (not query or pid1 is True),
             'query tracing requires PID 1 samples')
    _require(type(pid1) is bool and (not pid1 or post_mount is True),
             'PID 1 samples require bounded post-mount observation')
    _require(type(post_mount) is bool and (not post_mount or data_by_role is True),
             'post-mount reset requires timed Data role diagnostics')
    _require(type(data_by_role) is bool and (not data_by_role or trace_bsd is True),
             'Data role trial requires detailed timed journal')
    _require(type(trace_bsd) is bool and (not trace_bsd or journal is True),
             'detailed BSD tracing requires diagnostic journal')
    _require(type(journal) is bool and (not journal or mount_timeout is True),
             'journal requires timed trial')
    _require(type(mount_timeout) is bool, 'expected an explicit timeout selection')
    inputs = {key: _input(tree, key) for key in PINS}
    original = _compile(tree, inputs, work / 'original', False)
    trial = _compile(tree, inputs, work / 'trial', True, mount_timeout=mount_timeout, journal=journal,
                     trace_bsd=trace_bsd, data_by_role=data_by_role, post_mount=post_mount, pid1=pid1, query=query,
                     early_manifest=early_manifest)
    _require(original == trial, 'different compiler diagnostics from plus37')
    _link(work / 'trial', 'chain.o', *(recipe.stem for recipe in RECIPES.values()))
    lines = _symbols(work / 'trial', 'chain.o')
    check_chain(lines)
    _require(('_iceland_trial_stage' in lines) == journal, 'mixed journal profile')
    if journal:
        _check_symbols(lines, ('iceland_trial_stage',))
    _require(inputs == {key: _input(tree, key) for key in PINS}, 'build inputs changed')
    return len(original)


def rehearse(tree, *, mapping=None, pin=None):
    _require((mapping is None) == (pin is None), 'supply both mapping and independent pin')
    tree = Path(tree).resolve(strict=True)
    inputs = {key: _input(tree, key) for key in PINS}
    root = Path(tempfile.gettempdir()).resolve()
    _require(not root.is_relative_to(tree) and not any((p / '.git').exists() for p in (root, *root.parents)),
             'use TMPDIR outside the source tree and Git')
    with tempfile.TemporaryDirectory(prefix='ice-xnu-mounts-', dir=root) as tmp:
        work = Path(tmp).resolve()
        warnings = compile_chain(tree, work)
        if mapping is not None:
            _pair(tree, work, mapping, pin)
    _require(inputs == {key: _input(tree, key) for key in PINS}, 'build inputs changed')
    return dict(arm64e_compiled=True, translation_units=[source.name for source in RECIPES],
                xnu_partial_linked=True, storage_pair_linked=mapping is not None,
                linked=False, boot_authorized=False, device_tested=False,
                required_provider=REQUIRED[0], baseline_warnings=warnings, new_warnings=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tree', type=Path)
    parser.add_argument('--mapping', type=Path)
    parser.add_argument('--pin')
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(rehearse(args.tree, mapping=args.mapping, pin=args.pin)))
