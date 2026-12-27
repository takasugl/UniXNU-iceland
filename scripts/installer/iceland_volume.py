#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 fixed-size volume group. Offline, regular-file-only builder.

Uses the owner's separately acquired v0.16.0 system_disk.py and APFS tools
from yzddmr6/onepluspad-2pro-macos (99d7077fe9ae0889d7c428395dc91a27b5b6fb83).
Never import the reference checkout directly. Run in a single-purpose process.
Existing SHNGROOT + 283 GiB installations cannot be converted by this builder.
"""
import argparse
from contextlib import contextmanager, redirect_stdout
import hashlib
import importlib.util
import io
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import uuid

import iceland_clean as clean
import iceland_store as store
from iceland_layout import require

M = 1 << 20
DISK = store.DISK_BYTES
WINDOWS = {'isc': (M, 1024*M), 'main': (1025*M, DISK - 1026*M)}
ROLES = {'isc': [('xART', 256), ('Hardware', 320)],
         'main': [('Macintosh HD', 1), ('Data', 64), ('Preboot', 16), ('VM', 8)]}
NONE = str(uuid.UUID(int=0))
DATA = clean.VOLUME_UUID
IDS = {name: str(uuid.uuid5(uuid.NAMESPACE_DNS, 'iceland.opd2513.' + name)).upper()
       for name in ('xART', 'Hardware', 'Preboot', 'VM')}
IDS.update({'Data': DATA, 'Macintosh HD': '84581E99-85BE-4957-AC53-2947E887B3E4'})
PINS = {
    'image/system_disk.py': '778080ad9d77c97beb18fa221d9da020ec1f240131d07e81af84cb46afaba2c3',
    'image/packed_ramdisk.py': '1ff29ca0e85eedf103b1ab870736b5bf0013588c26d0a410b02aa4c84c0a8d7e',
    'image/apfs-tools/scripts/apfs-add-volumes.py': 'fc2c1f0ad83ec7fdf72183edb6998c145342f9e2b4fe05efa3a61525dcc6642f',
    'image/apfs-tools/scripts/data_store.py': '73f650001fb4f65605b73192e2e1b032711484c47b216754d0ac4b8c4e9577c7',
    'image/apfs-tools/scripts/grow-data-store.py': 'b7300159678c969794960c001fe3187cb7d84b3af8c9cf6e6d4da038f89c7323',
}
TOOLS = {'mkapfs': '374763ac89930643bbae600f709e29fc212de2be48d2ae1b829c231f128cc00a',
         'apfsck': '861d6f63f6dc5d903e0a65e29cc82ca0a262cb03c9cb1f701c69cdd9cbb800ff'}
_LOCK = threading.RLock()


def regular(path, size):
    meta = Path(path).lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_size == size,
            'expected one private regular file of the exact size')
    return meta


def _checked(path, expected, limit):
    n = path.lstat().st_size
    require(0 < n <= limit, 'tool input length')
    regular(path, n)
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, 'wrong reference tool revision')
    return data


def sources(root):
    return {name: _checked(Path(root) / name, pin, M) for name, pin in PINS.items()}


def check_tool(path, name):
    _checked(Path(path), TOOLS[name], 2*M)
    return Path(path).resolve()


@contextmanager
def reference(path):
    """Use only the five pinned files. Remove imported helpers and search paths afterwards."""
    with _LOCK, tempfile.TemporaryDirectory(prefix='ice-vol-src-') as folder:
        directory = Path(folder)
        for name, content in sources(path).items():
            target = directory / name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(content)
        old = sys.path[:]
        saved = {name: sys.modules.pop(name, None) for name in ('packed_ramdisk', 'data_store')}
        try:
            spec = importlib.util.spec_from_file_location('icedisk', directory / 'image/system_disk.py')
            sd = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(sd)
            require(sd.geometry(DISK) == tuple(WINDOWS.values())
                    and sd.store_header(store.PAGES, 1) == store.store_header(store.PAGES, 1)
                    and store.TAIL_BYTES >= 712 * M, 'system disk geometry mismatch')
            yield sd
        except SystemExit as error:
            raise ValueError('APFS reference rejected the checkpoint or layout') from error
        finally:
            sys.path[:] = old
            for name, module in saved.items():
                sys.modules.pop(name, None)
                if module is not None:
                    sys.modules[name] = module


def validate(layout):
    require(set(layout) == set(WINDOWS), 'wrong container set')
    for which, (start, size) in WINDOWS.items():
        box = layout[which]
        require((box['offset'], box['size']) == (start, size) and len(box['volumes']) == len(ROLES[which]),
                'wrong container size or volume count')
        for idx, (name, role) in enumerate(ROLES[which]):
            v = box['volumes'][idx]
            shared = role in (1, 64)
            require((v['index'], v['role'], v['name'], v['uuid']) == (idx, role, name, IDS[name])
                    and v['group'] == (DATA if shared else NONE)
                    and (not shared or v['features'] & 0x10), 'invalid APFS role, UUID or volume group')
    return dict(format='iceland-unified-v1', virtual_disk_bytes=DISK, main_bytes=WINDOWS['main'][1],
                data_shares_system_space=True, volumes=layout, device_tested=False)


def verify_gpt(sd, path):
    regular(path, DISK)
    with Path(path).open('rb') as f:
        for off, data in sd.gpt(DISK):
            require(os.pread(f.fileno(), len(data), off) == data, 'invalid protective MBR or GPT')


def _layout(sd, path):
    verify_gpt(sd, path)
    tools = sd.volume_tools()
    result = {}
    with Path(path).open('rb') as f:
        for which, (start, size) in WINDOWS.items():
            # Upstream Image.__init__ opens the image for writing. The inspector
            # has no such permission and reads only through a read-only mapping.
            image = tools.Image.__new__(tools.Image)
            with mmap.mmap(f.fileno(), size, offset=start, access=mmap.ACCESS_READ) as image.map:
                nx = image.block(0)
                require(nx[32:36] == b'NXSB' and struct.unpack_from('<IQ', nx, 36) == (4096, size // 4096),
                        'bad APFS container capacity')
                cp = tools.Container(image)
                require(cp.sb == nx, 'uncommitted or stale APFS block zero')
                volumes = []
                for i, _, _, ap in cp.volumes():
                    require(ap[32:36] == b'APSB' and ap[:8] == tools.checksum(ap), 'APFS superblock')
                    def identifier(at):
                        return str(uuid.UUID(bytes=bytes(ap[at:at + 16]))).upper()
                    volumes.append(dict(index=i, role=struct.unpack_from('<H', ap, tools.APSB_ROLE)[0],
                                        name=bytes(ap[tools.APSB_NAME:tools.APSB_NAME+256]).split(b'\0')[0].decode(),
                                        uuid=identifier(tools.APSB_UUID), group=identifier(tools.APSB_GROUP),
                                        features=tools.u64(ap, tools.APSB_FEATURES)))
                result[which] = dict(offset=start, size=size, volumes=volumes)
    return validate(result)


def inspect(path, ref):
    with reference(ref) as sd:
        return _layout(sd, path)


class _Formatter:
    """The pinned root-owner patch already sets root:wheel on new volumes."""
    DEVNULL = subprocess.DEVNULL

    def __init__(self, tool):
        self.tool = tool

    def run(self, args, **kwargs):
        require(args[:3] == ['unshare', '-r', str(self.tool)], 'unexpected formatter command')
        return subprocess.run(args[2:], stdin=self.DEVNULL, timeout=60, **kwargs)


def _copy(stream, target, offset, count):
    target.seek(offset)
    digest = hashlib.sha256()
    while count:
        data = stream.read(min(4*M, count))
        require(data, 'short source read')
        digest.update(data)
        if data == bytes(len(data)):
            target.seek(len(data), 1)
        else:
            require(target.write(data) == len(data), 'short disk write')
        count -= len(data)
    return digest.hexdigest()


def _assemble(sd, root, disk, mk, scratch):
    tools = sd.volume_tools(mk)
    tools.subprocess = _Formatter(mk)
    start, size = WINDOWS['main']
    with disk.open('xb') as out:
        out.truncate(DISK)
        for offset, data in sd.gpt(DISK):
            out.seek(offset)
            require(out.write(data) == len(data), 'short GPT write')
        isc = scratch / 'isc'
        sd.isc_container(tools, mk, isc, IDS)
        with isc.open('rb') as src:
            _copy(src, out, *WINDOWS['isc'])
        with root.open('rb') as src:
            src.seek(M)
            _, _, count, sha = clean.WINDOWS[0]
            require(_copy(src, out, start, count) == sha, 'wrong System input')
        out.flush()
        os.fsync(out.fileno())
    image = tools.Image(disk, start, size)
    try:
        specs = [(name, tools.ROLES[role], False, IDS[name]) for name, role in
                 (('Data', 'D'), ('Preboot', 'B'), ('VM', 'V'))]
        tools.add_volumes(image, specs, grow_to=size, group_with=0)
        image.map.flush()
        os.fsync(image.handle.fileno())
    finally:
        image.map.close()
        image.handle.close()


def build(root, out, ref, mkapfs, *, fill=None):
    """Publish only after readback. fill runs only on this invocation's new scratch disk."""
    root, out = Path(root), Path(out)
    require(not os.path.lexists(out) and out.parent.is_dir()
            and not any(os.path.lexists(parent / '.git') for parent in out.resolve().parents),
            'choose a new private disk outside Git')
    before = regular(root, clean.layout.ROOT_BLOCKS * 4096)
    mk = check_tool(mkapfs, 'mkapfs')
    clean.verify_root(root)
    with reference(ref) as sd, tempfile.TemporaryDirectory(dir=out.parent, prefix='.volumes-') as tmp:
        disk = Path(tmp) / 'disk'
        with redirect_stdout(io.StringIO()):
            _assemble(sd, root, disk, mk, Path(tmp))
        result = _layout(sd, disk)
        if fill is not None:
            fill(root, disk)
            require(_layout(sd, disk) == result, 'volume identities changed during population')
        after = regular(root, before.st_size)
        require(os.path.samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns,
                'source changed during assembly')
        with disk.open('rb') as f:
            os.fsync(f.fileno())
        os.link(disk, out)
        result['populated'] = fill is not None
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--disk', type=Path, required=True)
    cmd = parser.add_subparsers(dest='op', required=True)
    cmd.add_parser('inspect')
    for key in ('structure', 'populate'):
        child = cmd.add_parser(key)
        child.add_argument('--root', type=Path, required=True)
        child.add_argument('--mkapfs', type=Path, required=True)
        if key == 'populate':
            child.add_argument('--apfsck', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.op == 'inspect':
        report = inspect(args.disk, args.reference)
    else:
        fill = None
        if args.op == 'populate':
            import iceland_volume_mount
            fill = iceland_volume_mount.filler(check_tool(args.apfsck, 'apfsck'))
        report = build(args.root, args.disk, args.reference, args.mkapfs, fill=fill)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
