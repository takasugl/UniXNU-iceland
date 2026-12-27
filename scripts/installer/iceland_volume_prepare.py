#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline OPD2513 installation rehearsal. No physical destination or device writer."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

import iceland_store as store
import iceland_volume as volume
import iceland_volume_mount as mount
import iceland_volume_update as update
from iceland_layout import require

PROFILE = 'opd2513-offline-unified-v1'
SEED = struct.pack('<8sIIQQ', b'DBRDISK1', 1, store.PAGE, store.DISK_BYTES, 0)
NAMES = {'disk', 'store', 'seed', 'report.json'}


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(src, dest):
    # Never replace even an empty destination created between setup and commit.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == 'linux':
        rc = libc.renameat2(-100, os.fsencode(src), -100, os.fsencode(dest), 1)  # RENAME_NOREPLACE
    elif sys.platform == 'darwin':
        rc = libc.renamex_np(os.fsencode(src), os.fsencode(dest), 4)  # RENAME_EXCL
    else:
        raise ValueError('exclusive directory rename unavailable')
    if rc:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    _sync(dest.parent)


def _destination(out):
    out = Path(out)
    parent = out.parent.resolve(strict=True)
    require(out.name not in ('', '.', '..', '.git') and not out.parent.is_symlink()
            and parent.is_dir() and not parent.stat().st_mode & 0o077
            and not any(os.path.lexists(p / '.git') for p in (parent, *parent.parents))
            and not os.path.lexists(out), 'choose a new result in a private directory outside Git')
    return parent / out.name


def _check_seed(path):
    volume.regular(path, len(SEED))
    require(path.read_bytes() == SEED, 'unexpected seed')


def _verify(work, ref, layout, info, progress):
    disk, packed = work / 'disk', work / 'store'
    _check_seed(work / 'seed')
    require(layout == dict(volume.inspect(disk, ref), populated=True), 'wrong assembled volume set')
    require(info == store.verify(disk, packed, expected=info) and info['present'] > 0,
            'store does not reproduce the assembled disk')
    progress('store-readback')
    check = update.rehearse(ref, packed, disk, source_identity=info['disk_identity'])
    require(check['status'] == 'unchanged', 'system update unexpectedly required')
    return dict(profile=PROFILE, layout=layout, storage=info, checkpoint=check['installed_xid'],
                device_tested=False, boot_verified=False, device_install_allowed=False)


def check(path, ref):
    """Check a previously built laboratory result, never authorize installation."""
    path = Path(path)
    require(not path.is_symlink() and not path.stat().st_mode & 0o077 and
            {p.name for p in path.iterdir()} == NAMES, 'expected a complete private rehearsal')
    raw = volume.clean.layout.read_file(path / 'report.json', 65536)
    report = json.loads(raw)
    require(report['profile'] == PROFILE, 'wrong rehearsal profile')
    actual = _verify(path, ref, report['layout'], report['storage'], lambda _: None)
    require(_encode(actual) == raw, 'report does not match readback')
    return actual


def _encode(report):
    return (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()


def prepare(root, out, ref, mkapfs, apfsck, *, record=None, region='zh_CN', progress=None):
    """Use only caller-owned, offline files. Account records stay inside the worker."""
    return _prepare(nullcontext(root), out, ref, mkapfs, apfsck,
                    record=record, region=region, progress=progress)


def _prepare(source, out, ref, mkapfs, apfsck, *, record, region, progress, before_pack=None, scratch=None):
    """Keep the input alive through all mount checks. Never remove a caller's input."""
    dest = _destination(out)
    emit = progress or (lambda _: None)
    fill = mount.filler(apfsck, record=record, region=region, progress=emit)
    # Probe exclusive rename on the actual filesystem before the long operation.
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='.probe-') as probe:
        trial = Path(probe) / 'a'
        trial.mkdir()
        _publish(trial, trial.with_name('b'))
    with tempfile.TemporaryDirectory(dir=scratch or dest.parent, prefix='.ice-work-') as tmp:
        work = Path(tmp) / 'result'
        work.mkdir(mode=0o700)
        disk, packed = work / 'disk', work / 'store'
        with source as root:
            emit('assemble')
            layout = volume.build(root, disk, ref, mkapfs, fill=fill)
            emit('volumes-complete')
        if before_pack is not None:
            before_pack(disk)
        with volume.reference(ref) as sd:
            sd.empty_seed(work / 'seed', volume.DISK)
        _check_seed(work / 'seed')
        _sync(work / 'seed')
        info = store.build(disk, packed, progress=lambda s: emit('store-' + s))
        result = _verify(work, ref, layout, info, emit)
        report = work / 'report.json'
        with report.open('xb') as f:
            f.write(_encode(result))
            f.flush()
            os.fsync(f.fileno())
        require({p.name for p in work.iterdir()} == NAMES and report.read_bytes() == _encode(result),
                'incomplete rehearsal')
        _sync(work)
        emit('publish')
        _publish(work, dest)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--reference', type=Path, required=True)
    p.add_argument('--result', type=Path, required=True)
    ops = p.add_subparsers(dest='op', required=True)
    ops.add_parser('check')
    child = ops.add_parser('prepare')
    for field in ('root', 'mkapfs', 'apfsck'):
        child.add_argument('--' + field, type=Path, required=True)
    args = p.parse_args()
    os.umask(0o077)
    if args.op == 'prepare':
        report = prepare(args.root, args.result, args.reference, args.mkapfs, args.apfsck,
                         progress=lambda step: print(step, file=sys.stderr, flush=True))
    else:
        report = check(args.result, args.reference)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
