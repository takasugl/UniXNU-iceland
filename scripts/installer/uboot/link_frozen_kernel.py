# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Disposable arm64e final link for the signed read-only trial only.

Requires a trusted local plus37 build and independent hashes of its inputs.
First reproduce the original kernel byte for byte. Then replace exactly four
translation units and the storage library. No signing, prelink or boot.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import NamedTuple

import rehearse_xnu_mounts as mounts

OBJ = mounts.OBJ.parents[1]
NAME = 'mach.development.bcm2837'
IMAGE = NAME+'.unstripped.noctf'
LIBS = NAME+'.link/'+NAME+'.linkarchives'
# Fixed public build recipe fingerprints with the local tree path normalized.
RECIPES = {
    '.LDFLAGS': '416b4a74d95d0c66a8146a1b0d3d010f5828209f5a010663ccc2e7b275271083',
    'link.filelist': '5aefef2e55c3da698e930b255b7d60903df669b8897f92e54412acdb0519f4b2',
    LIBS: '7369b3a06f48cc0f6f094c602901176558284421e2f2af0f3be89e5598f9511d',
    'all-alias.exp': 'fa983a833cca0d0686f039c6a9e76e33e6f5cd0408f936da3c042baa33ca15fb',
    'symbolsets.plist': '900ffcf66ae29efe5d1da899e0cc1f9de5ec9be8ca8fc71c352c4305c8f5a0af',
}
LAST = ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')
require = mounts._require


class Baseline(NamedTuple):
    kernel: str
    objects: str
    libraries: str


def read(path):
    st = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode)
            and 0 < st.st_size <= 160 << 20, 'unexpected link input')
    return path.read_bytes()


def digest(paths):
    return hashlib.sha256(b''.join(hashlib.sha256(read(p)).digest() for p in paths)).hexdigest()


def recipe(tree, baseline):
    require(type(baseline) is Baseline and
            all(type(p) is str and re.fullmatch('[0-9a-f]{64}', p) for p in baseline),
            'independent plus37 digests required')
    require(tree.is_absolute() and not any(c in str(tree) for c in '\n\r,'), 'unexpected tree path')
    obj = tree/OBJ
    recipes = {}
    for name, pin in RECIPES.items():
        data = read(obj/name).replace(os.fsencode(tree), b'TREE')
        require(hashlib.sha256(data).hexdigest() == pin, 'link recipe changed')
        if name in ('.LDFLAGS','link.filelist',LIBS):
            recipes[name] = [s.replace('TREE/',str(tree)+'/') for s in data.rstrip(b'\0').decode().split()]
    flags, libs = recipes['.LDFLAGS'], recipes[LIBS]
    objects = list(map(Path, recipes['link.filelist']))
    archives = [Path(a.split(',')[-1]) for a in libs if a.endswith('.a')]
    archives.append(tree/'.cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a')
    old = '-Wl,-force_load,'+str(tree/'build/sheng-ufs/libShengUfs.a')
    targets = [tree/p.with_suffix('') for p in mounts.RECIPES.values()]
    require(all(p.is_relative_to(tree) for p in objects+archives) and len(objects) == 1088
            and all(objects.count(p) == 1 for p in targets) and libs.count(old) == 1
            and flags[0] == str(mounts.BIN/'clang++') and flags[-1] == '-lcc_kext',
            'unexpected link inputs')
    tail = [obj/name for name in LAST]
    require(digest(objects+tail) == baseline.objects and digest(archives) == baseline.libraries
            and hashlib.sha256(read(obj/IMAGE)).hexdigest() == baseline.kernel,
            'untrusted plus37 build')
    return flags, libs, objects, tail, targets, old


def final_symbols(text):
    names = mounts.CHAIN_DEFS + mounts.STORAGE + (
        'iceland_verified_apfs_role','iceland_forget_media','iceland_system_resume','VNOP_IOCTL')
    # Match strong text providers at the new executable address.
    symbols = {}
    for line in text.splitlines():
        if line.strip():
            symbols.setdefault(line.split()[-1], []).append(line.strip())
    for name in names:
        rows = symbols.get('_'+name, [])
        require(len(rows) == 1 and re.fullmatch(r'[0-9a-fA-F]{16} \(__TEXT_EXEC,__text\) external _'+name,
                                                rows[0]), 'missing final provider: '+name)
    require('_iceland_create_ufs_window' not in symbols, 'unexpected legacy factory')


def link(tree, work, baseline):
    require(work.resolve(strict=True) == work and not work.stat().st_mode & 0o077
            and not work.is_relative_to(tree) and not any((p/'.git').exists() for p in (work,*work.parents))
            and not any(c in str(work) for c in '\n\r,'), 'use private scratch outside Git')
    old_image = read(tree/OBJ/IMAGE)
    reference = None
    for mode in ('original-link', 'read-only-link'):
        location = work/mode
        location.mkdir(mode=0o700)
        flags, libs, objects, tail, targets, old = recipe(tree, baseline)
        if reference is not None:
            for path in targets:
                objects[objects.index(path)] = work/'trial'/path.name
            libs[libs.index(old)] = '-Wl,-force_load,'+str(work/'StorageAudit.a')
        (location/'link.filelist').write_text(''.join(str(p)+'\n' for p in objects))
        cmd = [*flags[:-1],'-filelist','link.filelist',*tail,'-o',location/IMAGE,flags[-1],*libs]
        options = mounts._settings(location)
        options['env'].update(RC_ProjectSourceVersion='12377.121.6', ZERO_AR_DATE='1')
        result = subprocess.run(cmd, capture_output=True, text=True, **options)
        require(result.returncode == 0, 'final link failed: '+result.stderr[-1024:])
        warnings = sorted(line for line in (result.stdout+result.stderr).splitlines() if 'warning:' in line)
        linked = read(location/IMAGE)
        require(linked[:16] == old_image[:16] and
                not subprocess.check_output([mounts.BIN/'nm','-u',IMAGE], **options).strip(),
                'unexpected Mach-O or unresolved symbol')
        if reference is None:
            require(old_image == linked, 'plus37 baseline was not reproduced')
            reference = warnings
        else:
            require(warnings == reference and old_image != linked, 'unexpected trial or linker warnings')
            final_symbols(mounts._symbols(location, IMAGE))
    recipe(tree, baseline)
    return dict(full_kernel_linked=True, link_warnings=len(reference), unresolved=0,
                kext_prelinked=False, boot_authorized=False, device_tested=False)
