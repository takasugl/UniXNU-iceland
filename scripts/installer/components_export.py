#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline component exporter. No network, Git operations, updates or device access.
The public component list is an independent review decision. A successful check
does not establish copyright, license compatibility or permission to publish.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import zlib

import iceland_rebuild as rb
import iceland_update as up
from iceland_layout import require


def checked_output(path):
    require(not os.path.lexists(path) and path.parent.is_dir()
            and not any(os.path.lexists(p / '.git') for p in path.resolve().parents),
            'choose a new output outside Git')


def review(path, kind):
    with up._regular(path, 8192) as stream:
        data = json.loads(stream.read(8193), object_pairs_hook=up._unique)
    require(type(data) is dict and data.keys() == {'kind', 'approved'}
            and data['kind'] == kind and type(data['approved']) is dict
            and data['approved'] and data['approved'].keys() <= rb.PUBLIC, 'invalid review')
    for entry in data['approved'].values():
        require(type(entry) is dict and entry.keys() == {'license', 'source', 'commit', 'sha256', 'reviewed'}
                and entry['reviewed'] is True
                and all(type(entry[k]) is str for k in ('source', 'commit', 'sha256', 'license'))
                and re.fullmatch(r'https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', entry['source'])
                and re.fullmatch('[0-9a-f]{40}', entry['commit'])
                and re.fullmatch('[0-9a-f]{64}', entry['sha256'])
                and re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9.+()-]{1,80}', entry['license'])
                and entry['license'].upper() not in ('UNKNOWN', 'NONE', 'PROPRIETARY', 'NOASSERTION'),
                'missing provenance or license review')
    return {k: v['sha256'] for k, v in data['approved'].items()}


def approved(parts, decisions):
    require(decisions and decisions.keys() <= rb.PUBLIC, 'unapproved release names')
    for name, sha in decisions.items():
        require(rb.digest(parts[name]) == sha, 'reviewed input changed')
        rb.components.validate(name, parts[name])
    return {name: parts[name] for name in decisions}


def audit(folder, key, kind, decisions):
    """Audit exact flat directory including metadata. No loose build files."""
    import iceland_origin
    folder = Path(folder)
    require(folder.is_dir() and not folder.is_symlink()
            and {p.name for p in folder.iterdir()} == rb.DESCRIPTORS | decisions.keys(),
            'unexpected release attachment')
    def read(name, limit):
        with up._regular(folder / name, limit) as f:
            require(os.fstat(f.fileno()).st_nlink == 1, 'hard link in release')
            return f.read(limit + 1)
    raw, sig = read('manifest.json', up.MAX_MANIFEST), read('manifest.sig', 64)
    if kind == 'first':
        iceland_origin.proof(raw, sig, key)
    else:
        up._manifest(up.REPO, kind, 0, key, folder)
    doc = rb.authenticate(read('recipe.json', rb.INDEX_LIMIT), read('recipe.sig', 64), kind, raw, key)
    require(doc['public'] == sorted(decisions), 'review list changed')
    files = approved({n: read(n, rb.LIMITS[n]) for n in decisions}, decisions)
    require(rb.index(files) == {k: doc['inputs'][k] for k in files}, 'unbound component')
    return doc


def export(*, kind, local, reviewed, record, key, out, version=None, legacy=False):
    import iceland_sign
    from uboot import sign_first
    checked_output(out)
    require(kind == 'boot' and type(version) is int or
            kind == 'first' and version is None and not legacy, 'provide a version for updates only')
    info = key.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and not info.st_mode & 0o077, 'private signer permissions')
    decisions = review(record, kind)
    public = approved(rb.read_parts(reviewed, kind, subset=decisions), decisions)
    rb.components.validate_release(reviewed, public)
    inputs = rb.read_parts(local, kind, subset=rb.names(kind) - decisions.keys()) | public
    outputs = rb.assemble(inputs, kind, legacy=legacy)
    # Keep even interrupted signing work away from the export destination.
    # Only reviewed components and their signed metadata may cross this boundary.
    with tempfile.TemporaryDirectory(dir=local.parent, prefix='.local-only-') as temp, \
            tempfile.TemporaryDirectory(dir=out.parent, prefix='.candidate-') as staging:
        work = Path(temp)
        verify = work / 'verify.der'
        verify.write_bytes(up._openssl('pkey', '-in', key, '-pubout', '-outform', 'DER'))
        private, release = work / 'signed-local', Path(staging) / 'reviewed'
        release.mkdir(mode=0o700)
        for name, data in outputs.items():
            up._write(work, name, data)
        if kind == 'first':
            sign_first.sign(template=work / 'template.bin', resident=work / 'resident.img', key=key, out=private)
        else:
            iceland_sign.sign(image=work / 'boot.img', key=key, version=version, out=private)
        for name in ('manifest.json', 'manifest.sig'):
            up._write(release, name, (private / name).read_bytes())
        manifest = (release / 'manifest.json').read_bytes()
        rb.verify_output(kind, manifest, outputs)
        raw = rb.document(kind, manifest, inputs, public, legacy=legacy)
        up._write(release, 'recipe.json', raw)
        up._write(release, 'recipe.sig', up._openssl('pkeyutl', '-sign', '-rawin', '-inkey', key,
                                                    '-in', release / 'recipe.json'))
        for name, data in public.items():
            up._write(release, name, data)
        audit(release, verify, kind, decisions)
        checked_output(out)
        release.rename(out)
        up._sync_dir(out.parent)
    return rb.digest(manifest)


def reconstruct(*, kind, source, local, key, out):
    """Rehearse a downloaded component set offline using an independent public key."""
    import iceland_origin
    checked_output(out)
    with up._regular(source / 'manifest.json', up.MAX_MANIFEST) as f:
        raw = f.read(up.MAX_MANIFEST + 1)
    with up._regular(source / 'manifest.sig', 64, 64) as f:
        sig = f.read(65)
    if kind == 'first':
        iceland_origin.proof(raw, sig, key)
    else:
        up._authenticate(raw, sig, key)
        meta = json.loads(raw, object_pairs_hook=up._unique)
        up._validate(meta, up.REPO, kind, 0)
        require(raw == up._canonical(meta), 'invalid update manifest')
    outputs = rb.rebuild(kind, kind, raw, key, offline=source, local=local)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix='.owner-') as temp:
        folder = Path(temp) / 'private'
        folder.mkdir(mode=0o700)
        for name, data in (outputs | {'manifest.json': raw, 'manifest.sig': sig}).items():
            up._write(folder, name, data)
        checked_output(out)
        folder.rename(out)
        up._sync_dir(out.parent)


def build_step(step, source, out, legacy):
    checked_output(out)
    if step == 'link':
        parts = rb.read_parts(source, 'boot', subset={'kernel.macho', 'KernelCache'})
        result = rb.link.prelink(parts['kernel.macho'], parts['KernelCache'])
        up._write(out.parent, out.name, result)
        return
    subset = set(rb.esp.FILES) | {'KernelCache'}
    if step == 'pack':
        subset |= {'BootShim', 'UEFI.fd'}
    parts = rb.read_parts(source, 'boot', subset=subset)
    files = rb.payload_files(parts)
    if step == 'esp':
        result = rb.esp.build_esp(files, first=not legacy)
        print(f'ESP CRC32 0x{zlib.crc32(result):08x}')
    else:
        result = rb.esp.pack(parts['BootShim'], parts['UEFI.fd'], files, first=not legacy)
    up._write(out.parent, out.name, result)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest='step', required=True)
    local = cmds.add_parser('rebuild', help='reconstruct a private bundle offline, never publish its output')
    local.add_argument('--kind', required=True, choices=('first', 'boot'))
    for name in ('source', 'local', 'key', 'out'):
        local.add_argument('--' + name, type=Path, required=True)
    for step in ('link', 'esp', 'pack', 'export', 'audit'):
        cmd = cmds.add_parser(step)
        if step in ('export', 'audit'):
            cmd.add_argument('--kind', required=True, choices=('first', 'boot'))
            for opt in ('key', 'record'):
                cmd.add_argument('--' + opt, type=Path, required=True)
        if step in ('link', 'esp', 'pack', 'audit'):
            cmd.add_argument('--source', type=Path, required=True)
        if step != 'audit':
            cmd.add_argument('--out', type=Path, required=True)
            if step == 'link':
                cmd.set_defaults(legacy=False)
            else:
                cmd.add_argument('--legacy', action='store_true')
        if step == 'export':
            cmd.add_argument('--version', type=int)
            for opt in ('local', 'reviewed'):
                cmd.add_argument('--' + opt, type=Path, required=True)
    opts = vars(parser.parse_args())
    step = opts.pop('step')
    if step == 'rebuild':
        reconstruct(**opts)
        print('Private local output only. Do not publish.')
    elif step == 'audit':
        audit(opts['source'], opts['key'], opts['kind'], review(opts['record'], opts['kind']))
        print('Verified component set and signatures. No distribution rights inferred.')
    elif step == 'export':
        print('Local candidate only. Manifest SHA-256', export(**opts))
    else:
        build_step(step, **opts)


if __name__ == '__main__':
    main()
