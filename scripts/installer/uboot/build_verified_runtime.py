#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the rescue verifier on a trusted Linux ARM64 host, outside Git.

Pass --output PRIVATE_DIR/verified-root.so. Retain the printed SHA-256
independently in the authenticated boot record. Package the file read-only
as root:root 0444 at /opt/iceland/verified-root.so. Never derive the expected
pin from that file or adjacent metadata on the tablet.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

import signed_map


def _linux_arm64():
    return sys.platform == 'linux' and os.uname().machine == 'aarch64'


def _check_linkage(path):
    report = subprocess.check_output(['readelf', '-dW', path], text=True, timeout=30,
                                     env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    needed = re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', report)
    if (len(needed) != report.count('(NEEDED)') or 'libcrypto.so.3' not in needed
            or set(needed) - {'libcrypto.so.3', 'libc.so.6', 'ld-linux-aarch64.so.1'}
            or re.search(r'\((?:RPATH|RUNPATH|FILTER|AUXILIARY|AUDIT|DEPAUDIT)\)', report)):
        raise ValueError('unexpected dependencies or loader paths')


def build(output):
    output = Path(output)
    parent = output.parent.resolve(strict=True)
    meta = parent.stat()
    if not _linux_arm64() or signed_map._RESCUE:
        raise ValueError('requires a Linux ARM64 build host')
    if (output.name != 'verified-root.so' or os.path.lexists(output) or output.parent.is_symlink()
            or not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077
            or any(os.path.lexists(p/'.git') for p in (parent, *parent.parents))):
        raise ValueError('use a fresh private destination outside Git')
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        lib = signed_map._compile(Path(tmp), rescue=True)
        _check_linkage(lib)
        data = lib.read_bytes()
        if not signed_map._arm64_library(data):
            raise ValueError('unexpected verifier architecture')
        lib.chmod(0o444)
        target = parent/output.name
        os.link(lib, target)
        if target.read_bytes() != data:
            raise ValueError('verifier publication failed')
    return hashlib.sha256(data).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--output', required=True, type=Path)
    args = p.parse_args()
    os.umask(0o077)
    print(build(args.output))


if __name__ == '__main__':
    main()
