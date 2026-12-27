#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline, unprivileged APFS tool build on Ubuntu arm64 for Iceland Linux 7.3.

Use --kernel-build with the board kernel's prepared build directory (including
Module.symvers), --kernel-release with its exact release, --sources with the two
pinned git archives below, --reference with a checkout of yzddmr6's
onepluspad-2pro-macos containing the four image/ patches, and --output with a
new directory. Requires make, gcc, binutils, clang/LLVM, patch, kmod, libc6-dev,
and linux-libc-dev. Nothing is installed or loaded. The other board's
Linux 7.4 API changes do not apply to Iceland 7.3.

Archive layout follows pins/image-tools.lock.toml in that project. From each
corresponding github.com/linux-apfs/<name> checkout, with commit and short
name as pinned below, use git archive --format=tar --prefix=<name>-<short>/
<commit> | gzip -n -9 > <sources>/<name>-<short>.tar.gz on GNU/Linux.
No network or git is used here.
"""
import argparse
import hashlib
import io
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile


PINS = {
    'linux-apfs-rw': (
        '03187127cd2e62cf78321cdb942eb3a7b17981f9',
        '8e320bddadcab2153cf4ab577953a35470384659d23a24719c0873b9894357c0',
        (('patches/linux-apfs-rw-user-data-block-counters.patch',
          'ee27dd9df90a22920d68b1d94d90465978e4537100561fa0e7f2ff28c95774da'),
         ('patches/linux-apfs-rw-archive-flags.patch',
          '288aed78457b25d60d39824744ce2c56da4236ebddc8e6b9cf6ee69332a5b414'))),
    'apfsprogs': (
        '1bd1c1c2140d13d1b6d2e03379316572bee70aa3',
        '6055716b3c3f8a6db71b899a7b9340ecf801c24f06ba86e30c0a6129beb3e546',
        (('patches/apfsprogs-root-owner.patch',
          '7bd5119e94fda2dc9525a48df9ffa892993d79e2e1406c18cebcf2458b78af50'),
         ('apfs-tools/patches/apfsprogs/0001-apfsck-weird-compressed-metadata.patch',
          '8b05e52228a5e0dbacd5a3a9771c4b28294aaa4f37a4d156ce7e62b8f1b72072'))),
}


def checked(path, sha):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 32 << 20:
        raise ValueError(f'expected small regular file: {path.name}')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError(f'wrong digest: {path.name}')
    return data


def source(name, directory, sources, reference):
    commit, sha, patches = PINS[name]
    stem = name + '-' + commit[:8]
    archive = checked(sources / (stem + '.tar.gz'), sha)
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
        if not all(Path(m.name).parts[:1] == (stem,) for m in tar):
            raise ValueError('wrong archive root')
        tar.extractall(directory, filter='data')
    tree = directory / stem
    for relative, pin in patches:
        subprocess.run(['patch', '--batch', '--fuzz=0', '-s', '-p1', '-d', tree],
                       input=checked(reference / 'image' / relative, pin), check=True)
    return tree


def check_version(tool, result):
    expected = (tool + ' ' + PINS['apfsprogs'][0][:8]).encode()
    if result.returncode or result.stdout.strip() != expected:
        raise ValueError('APFS tool version check failed')


def build(args):
    if platform.system() != 'Linux' or platform.machine() != 'aarch64' or os.geteuid() == 0:
        raise ValueError('use an unprivileged Linux arm64 builder')
    target, release = args.kernel_build.resolve(), args.kernel_release
    if not (re.fullmatch(r'7\.3\.[0-9]+[A-Za-z0-9._+-]*', release)
            and (target / 'include/config/kernel.release').read_text().strip() == release
            and (target / 'Module.symvers').is_file()):
        raise ValueError('expected a matching, built Linux 7.3 kernel')
    config = (target / '.config').read_text().splitlines()
    for key in ('ARM64', 'MODULES', 'NAMESPACES', 'BLK_DEV_LOOP', 'EXT4_FS'):
        if 'CONFIG_' + key + '=y' not in config:
            raise ValueError('missing kernel feature CONFIG_' + key)
    if os.path.lexists(args.output):
        raise ValueError('output must be a new path')
    with tempfile.TemporaryDirectory(prefix='iceland-apfs-', dir=args.output.parent) as tmp:
        work = Path(tmp).resolve()
        module = source('linux-apfs-rw', work, args.sources, args.reference)
        progs = source('apfsprogs', work, args.sources, args.reference)
        out = work / 'out'
        out.mkdir()
        short = PINS['linux-apfs-rw'][0][:8]
        (module / 'version.h').write_text(f'#define GIT_COMMIT "{short}"\n')
        subprocess.run(['make', '-C', target, 'ARCH=arm64', 'LLVM=1', f'M={module}', 'modules'], check=True)
        ko = out / 'apfs.ko'
        shutil.copyfile(module / ko.name, ko)
        if not subprocess.check_output(['modinfo', '-F', 'signer', ko]).strip():
            subprocess.run(['strip', '--strip-debug', ko], check=True)
        for field, expected in (('name', 'apfs'), ('vermagic', release), ('version', short)):
            if subprocess.check_output(['modinfo', '-F', field, ko], text=True).split()[0] != expected:
                raise ValueError('wrong module ' + field)
        for tool in ('mkapfs', 'apfsck'):
            subprocess.run(['make', '-C', progs / tool, 'CC=gcc', 'AR=ar', 'CFLAGS=-O2', 'LDFLAGS=-static',
                            'GIT_COMMIT=' + PINS['apfsprogs'][0][:8]], check=True)
            dest = out / tool
            shutil.copy(progs / tool / tool, dest)
            subprocess.run(['strip', dest], check=True)
            if b'INTERP' in subprocess.check_output(['readelf', '-l', dest]):
                raise ValueError('expected statically linked APFS tools')
            result = subprocess.run([dest, '-v'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=10)
            check_version(tool, result)
        out.rename(args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-release', required=True)
    for flag in ('kernel-build', 'reference', 'sources', 'output'):
        parser.add_argument('--' + flag, type=Path, required=True)
    try:
        build(parser.parse_args())
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
