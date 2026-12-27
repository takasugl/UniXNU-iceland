# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Populate a new scratch disk in an isolated Linux mount namespace only.

The parent builder authenticates the clean input and verifies the disk twice.
Nothing here accepts a device argument, repairs a volume, or mounts the host.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import sys
import tempfile

import iceland_account as account
import iceland_volume as v
from iceland_layout import require


def source(index):
    require(type(index) is int and 0 <= index < len(v.clean.WINDOWS), 'unknown source')
    start = v.M + sum((part[2] + v.M - 1) // v.M * v.M for part in v.clean.WINDOWS[:index])
    return start, v.clean.WINDOWS[index][2]


def options(container, slot, *, write):
    require(type(slot) is int and type(write) is bool and
            0 <= slot < {'main': 4, 'isc': 2, 'source': 1}.get(container, 0)
            and (not write or (container == 'main' and slot in (1, 2))), 'unsafe volume mode')
    return ('readwrite' if write else 'ro') + f',vol={slot},nodev,nosuid,noexec'


@contextmanager
def _mounted(path, folder, container, slot, *, write=False, input_index=None):
    opts = options(container, slot, write=write)
    window = source(input_index) if container == 'source' else v.WINDOWS[container]
    point = folder / (container + str(slot) + '-' + str(input_index))
    point.mkdir(exist_ok=True, mode=0o700)
    require(not point.is_mount() and not point.is_symlink() and not any(point.iterdir()), 'mountpoint busy')
    with account._loop(path, *window, readonly=not write) as dev:
        account._run('/bin/mount', '-t', 'apfs', '-o', opts, dev, point, timeout=90)
        try:
            require(point.is_mount() and bool(os.statvfs(point).f_flag & os.ST_RDONLY) != write,
                    'mount not private or wrong mode')
            yield point
        finally:
            account._run('/bin/umount', point, timeout=90)
        require(not point.is_mount(), 'APFS volume still active')


def _namespace():
    require(sys.platform == 'linux' and os.geteuid() == 0 and
            os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'use a private Linux mount namespace')
    require(not any('shared:' in line for line in Path('/proc/self/mountinfo').read_text().splitlines()),
            'mount propagation is not private')
    require(Path('/sys/module/apfs/version').read_text().strip() == '03187127', 'wrong APFS module')


def filler(checker, *, record=None, region='zh_CN', progress=None):
    _namespace()
    import iceland_volume_files as files
    checker = v.check_tool(checker, 'apfsck')

    def fill(root, disk):
        _namespace()
        v.regular(root, v.clean.layout.ROOT_BLOCKS * 4096)
        v.regular(disk, v.DISK)
        require(disk.name == 'disk' and disk.parent.name.startswith('.volumes-')
                and disk.parent.stat().st_mode & 0o077 == 0, 'expected a fresh private scratch disk')
        with tempfile.TemporaryDirectory(prefix='ice-mount-', dir='/run') as tmp:
            base = Path(tmp)
            for write in (True, False):
                if progress:
                    progress('populate' if write else 'verify')
                if not write:
                    for window in v.WINDOWS.values():
                        with account._loop(disk, *window, readonly=True) as dev:
                            account._run(checker, '-c', dev, timeout=1200)
                # Use a separate read-only input device. Never mount the same
                # APFS container through two independent writable loop devices.
                with _mounted(root, base, 'source', 0, input_index=0) as system, \
                        _mounted(disk, base, 'main', 1, write=write) as data:
                    (files.populate_data if write else files.verify_data)(system, data, record, region)
                if progress:
                    progress('data-written' if write else 'data-verified')
                with _mounted(root, base, 'source', 0, input_index=1) as system_os, \
                        _mounted(root, base, 'source', 0, input_index=2) as app, \
                        _mounted(disk, base, 'main', 2, write=write) as preboot:
                    (files.populate_preboot if write else files.verify_preboot)(system_os, app, preboot)
                if progress:
                    progress('preboot-written' if write else 'preboot-verified')
            free = []
            for container, count in (('isc', 2), ('main', 4)):
                for slot in range(count):
                    with _mounted(disk, base, container, slot) as point:
                        if container == 'main':
                            st = os.statvfs(point)
                            free.append(st.f_bfree * st.f_frsize)
                            if slot == 0:
                                require((point / 'System/Library/Templates/Data').is_dir(), 'missing system template')
            require(len(set(free)) == 1 and 0 < free[0] < v.WINDOWS['main'][1], 'shared capacity mismatch')
            if progress:
                progress('verified-six-volumes')
    return fill
