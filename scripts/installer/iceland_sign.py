#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline maintainer tool. Never ship this script or private keys on the tablet.

Example with a disposable local test key and a private release directory:
  umask 077
  T=$(mktemp -d)
  openssl genpkey -algorithm ED25519 -out "$T/test.key"
  openssl pkey -in "$T/test.key" -pubout -out "$T/test.pub"
  python3 iceland_sign.py --key "$T/test.key" --version 37 --image /path/to/boot.img --out "$T/r37"
  python3 iceland_update.py verify "$T/r37" --current 36 --public-key "$T/test.pub"
Only the input image, manifest.json and manifest.sig are copied into r37.
Publishing, provisioning the trusted public key and pinning the minimum
version are separate operations. Never use the temporary key in production.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

import iceland_update as up


@up._errors
def sign(*, image, key, version, out, kind='boot', repo=up.REPO):
    """Create a new signed offline directory, checking the result before rename."""
    meta = up._target(repo, kind, 0)
    key, out = Path(key).absolute(), Path(out).absolute()
    permissions = key.lstat()
    up._require(stat.S_ISREG(permissions.st_mode) and permissions.st_uid == os.geteuid()
                and not permissions.st_mode & 0o077, 'use a private key file with mode 0600')
    up._require(not os.path.lexists(out), 'output path already exists')
    der = up._check_key(up._openssl('pkey', '-in', key, '-pubout', '-outform', 'DER'))
    tmp = Path(tempfile.mkdtemp(prefix='.signing-', dir=out.parent))
    try:
        with up._regular(image, up.LIMITS[kind]) as src:
            size = os.fstat(src.fileno()).st_size
            with (tmp / meta['file']).open('x+b') as stream:
                digest = up._digest(src, size, stream)
                up._sync(stream)
                meta.update(version=version, size=size, sha256=digest)
                up._validate(meta, repo, kind, 0)
                if kind == 'boot':
                    up._check_boot(stream, size)
        raw = up._canonical(meta)
        up._write(tmp, 'manifest.json', raw)
        signature = up._openssl('pkeyutl', '-sign', '-rawin', '-inkey', key,
                                '-in', tmp / 'manifest.json')
        up._write(tmp, 'manifest.sig', signature)
        with tempfile.TemporaryDirectory(prefix='iceland-sign-check-') as name:
            pub = Path(name) / 'test.der'
            pub.write_bytes(der)
            up.verify(tmp, current=0, public_key=pub, kind=kind, repo=repo,
                      expected_sha256=digest)
        up._sync_dir(tmp)
        tmp.rename(out)
        up._sync_dir(out.parent)
        return up._result(meta, 'signed', out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('key', 'image', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--version', type=int, required=True)
    parser.add_argument('--repo', default=up.REPO)
    parser.add_argument('--kind', default='boot', choices=up.LIMITS)
    try:
        print(json.dumps(sign(**vars(parser.parse_args()))))
    except up.UpdateError as exc:
        print(json.dumps({'status': 'error', 'message': str(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
