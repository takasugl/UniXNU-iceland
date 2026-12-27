# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline fifth-object link for the immutable OPD2513 plus37 diagnostic.

Reuse a previously reviewed four-object frozen link. Supply its independently
recorded SHA-256 digests: ordered inputs (kern_exec, bsd_init, IOKitBSDInit,
vfs_syscalls, StorageAudit), kernel, and sorted TREE-normalized warning lines.
Both signed tables and an exact unmounted store are mandatory. The two
control kernels still contain persistent diagnostics. Never boot any output.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
from typing import NamedTuple
import uuid

import link_frozen_kernel as kernel
import rehearse_frozen_boot as frozen
import rehearse_ram_log as ram

mounts, require = kernel.mounts, kernel.require
NAMES = ('kern_exec.o', 'bsd_init.o', 'IOKitBSDInit.cpo', 'vfs_syscalls.o')
ARCHIVE = 'StorageAudit.a'


class Prior(NamedTuple):
    inputs: str
    kernel: str
    warnings: str


def _copy(inputs, control, pin):
    folder = control/'trial'
    folder.mkdir(mode=0o700)
    files = []
    for name in NAMES + (ARCHIVE,):
        data = frozen.signed.bounded(inputs/name, 16, 16 << 20)
        require(data.startswith(b'!<arch>\n' if name == ARCHIVE else ram.ARM64E), 'wrong frozen object type')
        target = (control if name == ARCHIVE else folder)/name
        target.write_bytes(data)
        files.append(target)
    require(kernel.digest(files) == pin, 'frozen input identity mismatch')
    return files


def _plan(tree, recipe, files, log):
    flags, libs, objects, tail, targets, old = recipe
    targets = [*targets, tree/ram.OBJECT]
    require([p.name for p in targets] == [*NAMES, ram.OBJECT.name]
            and [p.name for p in files] == [*NAMES, ARCHIVE] and log.name == ram.OBJECT.name
            and all(objects.count(p) == 1 for p in targets) and libs.count(old) == 1,
            'ambiguous five-unit link')
    obj = objects.copy()
    for path, replacement in zip(targets, [*files[:-1], log], strict=True):
        obj[objects.index(path)] = replacement
    archives = libs.copy()
    archives[libs.index(old)] = '-Wl,-force_load,' + str(files[-1])
    require(not set(obj).intersection(targets) and old not in archives and len(set(obj)) == len(obj),
            'legacy component in trial')
    return flags, archives, obj, tail


def _check_output(folder, prior_image, raw, proof):
    image = kernel.read(folder/kernel.IMAGE)
    require(image[:16] == prior_image[:16] and image != prior_image and b'OPD2513LOG01' not in image
            and not ram._run(folder, [ram.BIN/'nm', '-u', kernel.IMAGE])[0].strip(),
            'invalid diagnostic Mach-O or unresolved symbols')
    frozen.check_pins(image, raw, proof)
    listing = mounts._symbols(folder, kernel.IMAGE)
    kernel.final_symbols(listing)
    names = [line.split()[-1] for line in listing.splitlines() if line.strip()]
    require(all(names.count('_' + s) == 1 for s in ram.RETAINED)
            and all('_' + s not in names for s in ram.REMOVED), 'lost diagnostic or linked writer')
    for name in ('iceland_import_frozen_seed', 'iceland_reject_frozen_write') + ram.DENIED:
        require(names.count('_' + name) == 1 and re.search(
            r'^[a-f0-9]{16} \(__TEXT_EXEC,__text\) external _' + name + '$', listing, re.M),
            'missing mandatory frozen diagnostic provider: ' + name)
    selected = ','.join('_' + n for n in ram.DENIED)
    code, _ = ram._run(folder, [ram.BIN/'llvm-objdump', '--disassemble-symbols=' + selected,
                                '--no-show-raw-insn', kernel.IMAGE])
    ram.check_denials(code)
    return image


def _emit(tree, folder, plan, expected):
    flags, libs, objects, tail = plan
    folder.mkdir(mode=0o700)
    (folder/'link.filelist').write_text(''.join(str(p)+'\n' for p in objects))
    cmd = [*flags[:-1], '-filelist', 'link.filelist', *tail, '-o', folder/kernel.IMAGE, flags[-1], *libs]
    settings = mounts._settings(folder)
    settings['env'].update(RC_ProjectSourceVersion='12377.121.6', ZERO_AR_DATE='1')
    result = subprocess.run(cmd, capture_output=True, text=True, **settings)
    require(result.returncode == 0, 'RAM diagnostic link failed: ' + result.stderr[-1024:])
    warnings = sorted(s.replace(str(tree), 'TREE') for s in (result.stdout+result.stderr).splitlines()
                      if 'warning:' in s)
    require(ram.sha(''.join(w+'\n' for w in warnings).encode()) == expected, 'different linker warnings')
    require(not ram._run(folder, [ram.BIN/'nm', '-u', kernel.IMAGE])[0].strip(), 'unresolved symbols')
    (folder/kernel.IMAGE).chmod(0o600)
    return len(warnings)


def _link(tree, work, inputs, files, baseline, prior, raw, proof):
    control = work/'controls'
    recipe = kernel.recipe(tree, baseline)
    _emit(tree, control/'original', recipe[:4], prior.warnings)
    require(kernel.read(control/'original'/kernel.IMAGE) == kernel.read(tree/kernel.OBJ/kernel.IMAGE),
            'wrong plus37 control')
    # The original object paths are present in the debug map. Reuse exactly
    # those inputs for this control only. Never normalize the linked Mach-O.
    original = [inputs/n for n in NAMES + (ARCHIVE,)]
    require(kernel.digest(original) == prior.inputs, 'changed frozen control inputs')
    flags, libs, objects, tail, targets, old = recipe
    control_objects = [inputs/p.name if p in targets else p for p in objects]
    libraries = ['-Wl,-force_load,'+str(original[-1]) if lib == old else lib for lib in libs]
    _emit(tree, control/'frozen', (flags, libraries, control_objects, tail), prior.warnings)
    previous = kernel.read(control/'frozen'/kernel.IMAGE)
    require(ram.sha(previous) == prior.kernel and b'OPD2513LOG01' in previous and
            kernel.digest(original) == kernel.digest(files) == prior.inputs, 'wrong frozen control')
    kernel.final_symbols(mounts._symbols(control/'frozen', kernel.IMAGE))
    frozen.check_pins(previous, raw, proof)
    diagnostic = ram.build(tree, work/'diagnostic')
    log = work/'diagnostic'/'trial'/ram.OBJECT.name
    folder = work/'trial'
    count = _emit(tree, folder, _plan(tree, kernel.recipe(tree, baseline), files, log), prior.warnings)
    image = _check_output(folder, previous, raw, proof)
    kernel.recipe(tree, baseline)
    require(kernel.digest(files) == prior.inputs and ram.sha(kernel.read(log)) == diagnostic['object_sha256']
            and image == kernel.read(folder/kernel.IMAGE), 'diagnostic material changed')
    return dict(full_kernel_linked=True, unresolved=0, link_warnings=count, kext_prelinked=False,
                device_tested=False, boot_authorized=False, bytes=len(image), sha256=ram.sha(image), diagnostic=diagnostic,
                controls_reproduced=True, frozen_read_only=True, live_store_checked=True,
                entire_image_read_only_verified=False, runtime_qualified=False)


def rehearse(tree, work, reference, installed, raw, proof, packed, baseline, inputs, prior):
    require(type(prior) is Prior and all(type(p) is str and re.fullmatch('[a-f0-9]{64}', p) for p in prior),
            'supply independent frozen control digests')
    temp = Path(tempfile.gettempdir()).resolve()
    require(tree.resolve(strict=True) == tree and work.parent.resolve(strict=True) == work.parent
            and inputs.resolve(strict=True) == inputs and not inputs.stat().st_mode & 0o077
            and not any(c in str(work)+str(inputs) for c in '\n\r,') and work.name not in ('', '..')
            and all(not p.is_relative_to(tree) and '.git' not in p.parts and
                    not any((d/'.git').exists() for d in (p,*p.parents)) for p in (temp, work)),
            'expected private scratch outside tree and Git')
    require(packed == frozen.packed(raw, proof) and proof.scope.minimum_xid == proof.xid,
            'unexpected checkpoint or KeepPacked input')
    work.mkdir(mode=0o700)
    control = work/'controls'
    control.mkdir(mode=0o700)
    files = _copy(inputs, control, prior.inputs)
    frozen.check_pins(kernel.read(files[-1]), raw, proof)
    frozen.build.check_symbols(ram._run(control, [ram.BIN/'nm', '-j', ARCHIVE])[0])
    store = frozen.fs.store
    with store._source(installed, store.STORE_BYTES) as (fd, identity):
        mapping = work/'checked.map'
        mapping.write_bytes(raw)
        frozen.validate(installed, reference, raw, proof, mapping)
        store._stable(fd, installed, identity)
        report = _link(tree, work, inputs, files, baseline, prior, raw, proof)
        store._stable(fd, installed, identity)
    report.update(keep_packed_sha256=ram.sha(packed), prior_sha256=prior.kernel)
    (work/'report.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('tree', 'out', 'reference', 'installed', 'mapping', 'manifest', 'anchor',
                'index', 'index-manifest', 'packed', 'inputs'):
        cli.add_argument('--'+key, type=Path, required=True)
    for key in ('kernel', 'objects', 'libraries', 'prior-kernel', 'prior-inputs', 'prior-warnings', 'anchor'):
        cli.add_argument('--'+key+'-sha256', required=True)
    cli.add_argument('--container', type=uuid.UUID, required=True)
    cli.add_argument('--generation', type=int, required=True)
    cli.add_argument('--xid', type=int, required=True)
    a = cli.parse_args()
    read = frozen.signed.bounded
    raw = read(a.mapping, 272, frozen.signed_map.MAX_MAP)
    index = read(a.index, 224, frozen.fs.MAX_INDEX)

    def envelope(path, data):
        n = 544 + 32*((len(data)+4095)//4096)
        return read(path, n, n)

    scope = frozen.signed.Scope(a.anchor_sha256, a.generation, a.container, a.xid)
    proof = frozen.Proof(scope, read(a.anchor, 395, 395), envelope(a.manifest, raw), index,
                         envelope(a.index_manifest, index), a.xid)
    baseline = kernel.Baseline(a.kernel_sha256, a.objects_sha256, a.libraries_sha256)
    prior = Prior(a.prior_inputs_sha256, a.prior_kernel_sha256, a.prior_warnings_sha256)
    size = 48 + ((32 + len(raw) + len(index) + 4095) & ~4095)
    print(json.dumps(rehearse(a.tree, a.out, a.reference, a.installed, raw, proof,
                              read(a.packed, size, size), baseline, a.inputs, prior)))


if __name__ == '__main__':
    main()
