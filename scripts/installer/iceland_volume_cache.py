#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a unified rehearsal from local 26C5035r images or explicit Apple downloads.

Only private, unpublished assembly work is reclaimed. Verified download ranges
survive retries. Opening the archives still requires access to Apple's service.
Supplied images and caller-owned ROOT files stay untouched.
No device writer, cache formatting or boot authorization.
"""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

import iceland_apple as apple
import iceland_clean as clean
import iceland_local as local
import iceland_volume_prepare as prep
from iceland_layout import require

ROOT_BYTES = clean.layout.ROOT_BLOCKS * clean.BLOCK
DOWNLOADS = '.apple-unified-26C5035r'
JOB = '.ice-unified-job-v1'
# Conservative starting estimate from a populated 26C5035r disk. Recompute
# against actual extents after population and before starting the second file.
DISK_ESTIMATE = 22 << 30
MARGIN = 1 << 30


def _free(folder):
    fs = os.statvfs(folder)
    return fs.f_bavail * fs.f_frsize


def _need(folder, n):
    require(_free(folder) >= n + MARGIN, 'insufficient space in the private installation cache')


def _sparse(folder):
    # Detect a filesystem reporting every byte as data without risking a
    # full-size allocation. The real builder also validates each extent.
    # Small files on APFS may be allocated in full even on a sparse volume.
    offset = 32 << 20
    with tempfile.TemporaryFile(dir=folder) as f:
        fd = f.fileno()
        os.ftruncate(fd, offset + clean.BLOCK)
        for at in (0, offset):
            require(os.pwrite(fd, b'x', at) == 1, 'short cache probe write')
        os.fsync(fd)
        hole = os.lseek(fd, 0, os.SEEK_HOLE)
        require(0 < hole < offset and hole < os.lseek(fd, hole, os.SEEK_DATA) <= offset
                and os.fstat(fd).st_blocks * 512 < offset, 'cache requires sparse files and extent lookup')


def _budget():
    return max(ROOT_BYTES + DISK_ESTIMATE, 2 * DISK_ESTIMATE + prep.store.PAYLOAD_OFFSET)


def _preflight(ref, mkapfs):
    # The cache's own loop, if any, is already occupied. Populating Preboot
    # mounts two read-only inputs alongside the writable output.
    require(len({dev for _, dev in local.free_loops()}) >= 3, 'need three free loop devices')
    prep.volume.check_tool(mkapfs, 'mkapfs')
    prep.volume.sources(ref)


def _marker(job, dest):
    # A private directory under an exclusive cache lock. Bind to both
    # directory identities and the unpublished destination, even after reboot.
    label = f'{dest.parent.stat().st_ino}/{job.lstat().st_ino}/{dest.name}'
    return job / ('.assembly-' + hashlib.sha256(os.fsencode(label)).hexdigest())


def _reclaim(job, dest):
    """Never recursively remove an arbitrary caller path. Check the entire tree first."""
    top = job.lstat()
    apple._owned(top, directory=True)
    require(top.st_dev == dest.parent.stat().st_dev and not job.is_mount(), 'unexpected workspace')
    if not any(job.iterdir()):
        # Stopped between mkdir and creation of the marker, or after its removal.
        job.rmdir()
        return
    marker = _marker(job, dest)
    require(os.path.lexists(marker), 'unrecognized unfinished workspace')
    apple._owned(marker.lstat())
    require(marker.lstat().st_size == 0, 'damaged workspace marker')
    source = r'\.ice-source-[a-z0-9_]{8}'
    work = r'\.ice-work-[a-z0-9_]{8}'
    result = work + '/result'
    building = result + r'/\.volumes-[a-z0-9_]{8}'
    directories = (source, work, result, building)
    files = (source + r'/ROOT\.img', building + '/(isc|disk)',
             result + r'/(disk|store|seed|report\.json|\.iceland-store-[0-9a-f]{32})')
    entries = []
    links = {}

    def inspect(folder):
        seen = set()
        for path in folder.iterdir():
            if path == marker:
                continue
            info = path.lstat()
            name = path.relative_to(job).as_posix()
            directory = stat.S_ISDIR(info.st_mode)
            match = next((rule for rule in (directories if directory else files)
                          if re.fullmatch(rule, name)), None)
            kind = match if directory or path.name.startswith('.iceland-store-') else name
            require(match and kind not in seen and info.st_dev == top.st_dev
                    and not path.is_mount() and info.st_uid == os.geteuid()
                    and (directory or stat.S_ISREG(info.st_mode)) and
                    not info.st_mode & 0o022,
                    'unexpected content in the unfinished workspace')
            seen.add(kind)
            if directory:
                inspect(path)
            else:
                # Exclusive publication uses link + unlink. A crash can
                # leave two names, but neither may escape this workspace.
                links.setdefault(info.st_ino, []).append(name)
            entries.append((path, info, directory))

    inspect(job)
    for _, info, directory in entries:
        if directory:
            continue
        names = sorted(links[info.st_ino])
        require(len(names) == info.st_nlink, 'external workspace alias')
        if len(names) != 1:
            require(len(names) == 2 and (
                (re.fullmatch(building + '/disk', names[0]) and names[1].endswith('/result/disk')) or
                (re.fullmatch(result + r'/\.iceland-store-[0-9a-f]{32}', names[0])
                 and names[1].endswith('/result/store'))), 'unexpected workspace alias')
    for path, info, directory in entries:
        require(os.path.samestat(info, path.lstat()), 'changed workspace entry')
        if directory:
            path.rmdir()
        else:
            path.unlink()
    prep._sync(job)
    marker.unlink()
    job.rmdir()
    prep._sync(dest.parent)


@contextmanager
def _workspace(dest):
    # The download cache lock must be held throughout. Only online jobs
    # use this area. The downloads and the final result are both siblings.
    job = dest.parent / JOB
    if os.path.lexists(job):
        _reclaim(job, dest)
    job.mkdir(mode=0o700)
    with os.fdopen(os.open(_marker(job, dest), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as marker:
        os.fsync(marker.fileno())
    prep._sync(job)
    prep._sync(dest.parent)
    try:
        yield job
    finally:
        _reclaim(job, dest)


@contextmanager
def _assembled_root(folder, emit, build):
    # Free bytes already exclude retained downloads and unrelated inputs.
    _need(folder, _budget())
    with tempfile.TemporaryDirectory(dir=folder, prefix='.ice-source-') as tmp:
        root = Path(tmp) / 'ROOT.img'
        emit('source-build')
        build(root)
        prep.volume.regular(root, ROOT_BYTES)
        _need(folder, DISK_ESTIMATE)
        emit('source-ready')
        yield root
    prep._sync(folder)
    emit('source-released')


@contextmanager
def _temporary_root(images, folder, emit):
    images = Path(images)
    require(not images.is_symlink() and images.is_dir(), 'expected a local input directory')
    for _, name, size, _ in clean.WINDOWS:
        prep.volume.regular(images / name, size)
    _sparse(folder)
    with _assembled_root(folder, emit, lambda root: clean.make_root(images, root)) as root:
        yield root


@contextmanager
def _locked_cache(folder):
    # Keep the job lock on the parent even if the downloads are renamed.
    parent = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(parent)
        apple._owned(info, directory=True)
        require(os.path.samestat(info, folder.lstat()), 'workspace parent changed')
        cache = folder / DOWNLOADS
        cache.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            saved = os.fstat(fd)
            apple._owned(saved, directory=True)
            require(os.path.samestat(saved, cache.lstat()) and info.st_dev == saved.st_dev
                    and not cache.is_mount(), 'unexpected download cache')
            yield cache
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _remaining(cache):
    require({p.name for p in cache.iterdir()} <= {r[0] for r in apple.RANGES},
            'unrelated files in the unified download cache')
    total = 0
    for name, _, size, _ in apple.RANGES:
        path = cache / name
        done = 0
        if os.path.lexists(path):
            info = path.lstat()
            apple._owned(info)
            require(info.st_size <= size, 'oversize download cache entry')
            # Match _download's resume boundary. This is a budget estimate
            # only. A completed entry still has to pass full digest checks.
            done = size if info.st_size == size else info.st_size // apple.STEP * apple.STEP
        total += size - done
    return total


@contextmanager
def _apple_source(cache, folder, emit):
    _need(folder, _remaining(cache) + _budget())
    _sparse(folder)
    context = apple._context()
    # Verify the pinned BuildManifest first. Never extract any window
    # until all three downloads and every resumed prefix have been checked.
    paths = [apple._download(context, cache, spec, emit) for spec in apple.RANGES]
    prep._sync(cache)
    with _assembled_root(folder, emit, lambda root: apple._assemble(context, paths[1:], root, emit)) as root:
        yield root


def _packing_space(disk):
    # A sparse copy may allocate more bytes than the source's st_blocks if
    # compression or sharing was in use. Count page-aligned readable ranges.
    store = prep.store
    with store._source(disk, store.DISK_BYTES) as (fd, _):
        required = sum(end - start for start, end in store._extents(fd, 0, store.DISK_BYTES))
    require(required > 0, 'empty unified disk')
    _need(disk.parent, required + store.PAYLOAD_OFFSET)


def prepare(images, out, ref, mkapfs, apfsck, *, record=None, region='zh_CN', progress=None):
    """Run the existing verified assembly with disjoint source and packing lifetimes."""
    dest = prep._destination(out)
    require(not {DOWNLOADS, JOB}.intersection(dest.parts), 'reserved cache name')
    _preflight(ref, mkapfs)
    source = _temporary_root(images, dest.parent, progress or (lambda _: None))
    return prep._prepare(source, dest, ref, mkapfs, apfsck, record=record, region=region,
                         progress=progress, before_pack=_packing_space)


def prepare_from_apple(out, ref, mkapfs, apfsck, *, allow_network, record=None, region='zh_CN', progress=None):
    """Opt-in download into a private sibling cache. Only publish a laboratory result."""
    require(allow_network is True, 'explicit network permission required')
    dest = prep._destination(out)
    require(not {DOWNLOADS, JOB}.intersection(dest.parts), 'reserved cache name')
    _preflight(ref, mkapfs)
    with _locked_cache(dest.parent) as cache, _workspace(dest) as job:
        source = _apple_source(cache, job, progress or (lambda _: None))
        return prep._prepare(source, dest, ref, mkapfs, apfsck, record=record, region=region,
                             progress=progress, before_pack=_packing_space, scratch=job)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--images', type=Path)
    source.add_argument('--download-from-apple', action='store_true')
    for field in ('result', 'reference', 'mkapfs', 'apfsck'):
        parser.add_argument('--' + field, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    def show(step):
        print(step, file=sys.stderr, flush=True)
    target = (args.result, args.reference, args.mkapfs, args.apfsck)
    if args.download_from_apple:
        result = prepare_from_apple(*target, allow_network=args.download_from_apple, progress=show)
    else:
        result = prepare(args.images, *target, progress=show)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
