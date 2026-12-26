#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
r"""Offline first-install signing for reviewed clean builds. Never ship this tool or the key.

  python3 -B sign_first.py --template build/template.bin --resident linux/resident.img \
      --key "$OWNER_KEY" --out /private/release/new

Use OpenSSL 3, lz4 and a separately stored owner Ed25519 key with restricted permissions. Only
the two verified images, canonical manifest and signature appear in the output.
Signing cannot determine provenance. Review both inputs before signing.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_firstboot as fb
import iceland_media as media
import iceland_update as up
from iceland_layout import require
from iceland_probe import digest, regular
from linux import start
if __package__:
    from .build_firstboot import kit_info
else:
    from build_firstboot import kit_info


def check_resident(kit: bytes, expected_der: bytes) -> None:
    """Reject an installer, a diagnostic kit or a resident with a different release key."""
    _, ramdisk, _ = start._segments(kit)
    entries = start._members(start._inflate(ramdisk))
    files = {name: data for name, (mode, data) in entries.items() if stat.S_ISREG(mode)}
    require('init' in entries and stat.S_ISLNK(entries['init'][0])
            and entries['init'][1] == b'rescue/mainline-init' and files.get('rescue/mainline-init')
            and files.get(start.OPERATOR) == b'v0.2' and start.FIRST not in entries and start.DIAG not in entries,
            'expected a resident operator kit without first-install or USB diagnostic privileges')
    for name in ('opt/iceland/tablet.py', 'opt/UniXNU/scripts/dual_sys/gpt.py',
                 'opt/UniXNU/drivers/DarwinBoot/Test/packed_ramdisk.py',
                 *(f'opt/iceland/iceland_{k}.py' for k in (*start.COMMON_MODULES, *start.INSTALL_MODULES))):
        require(files.get(name), 'missing resident module ' + name)
    require(not any(path.startswith(('opt/provision/', 'opt/offline/'))
                    or path.endswith(('/iceland_sign.py', '/sign_first.py', '.key')) for path in entries),
            'unexpected signing or provisioning files')
    for data in files.values():
        head = bytes(data[:80]).lstrip()
        require(not (head.startswith(b'-----BEGIN ') and b'PRIVATE KEY-----' in head),
                'private key material in resident image')
    pem = files.get('etc/iceland/update.pub')
    require(pem and len(pem) < 4096, 'missing resident update key')
    lines = bytes(pem).strip().splitlines()
    require(len(lines) >= 3 and lines[0] == b'-----BEGIN PUBLIC KEY-----'
            and lines[-1] == b'-----END PUBLIC KEY-----'
            and base64.b64decode(b''.join(lines[1:-1]), validate=True) == up._check_key(expected_der),
            'resident update public key does not match signing key')


def sign(*, template, resident, key, out):
    template, resident, key, out = (Path(p).absolute() for p in (template, resident, key, out))
    meta = key.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
            and not meta.st_mode & 0o077 and meta.st_nlink == 1, 'use a private owner key without additional hard links')
    require(not os.path.lexists(out) and out.parent.is_dir()
            and not any((p / '.git').exists() for p in out.resolve().parents),
            'choose a new output directory outside Git')
    require(all(not key.resolve().is_relative_to(folder.resolve())
                for folder in (template.parent, resident.parent, out)), 'store the key outside build directories')
    images = {name: regular(path, media.BOARD[name], exact=False)
              for name, path in [('template.bin', template), ('resident.img', resident)]}
    size, sha = kit_info(images['resident.img'])
    fb.verify_template(images['template.bin'], template_sha256=digest(images['template.bin']),
                       kit_size=size, kit_sha256=sha)
    der = up._check_key(up._openssl('pkey', '-in', key, '-pubout', '-outform', 'DER'))
    check_resident(images['resident.img'], der)
    with tempfile.TemporaryDirectory(prefix='.ice-first-sign-', dir=out.parent) as tmp:
        stage = Path(tmp) / 'board'
        stage.mkdir(mode=0o700)
        for name, data in images.items():
            up._write(stage, name, data)
        doc = media.describe(stage)
        require(doc['files'] == {k: [len(v), digest(v)] for k, v in images.items()},
                'staged components changed')
        raw = up._canonical(doc)
        up._write(stage, 'manifest.json', raw)
        signature = up._openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', stage / 'manifest.json')
        up._write(stage, 'manifest.sig', signature)
        public = Path(tmp) / 'verify.der'
        public.write_bytes(der)
        require(media.board(stage, public) == (raw, signature, images), 'release verification failed')
        up._sync_dir(stage)
        require(not os.path.lexists(out), 'output already exists')
        stage.rename(out)
        up._sync_dir(out.parent)
    return doc


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('template', 'resident', 'key', 'out'):
        parser.add_argument('--' + flag, type=Path, required=True)
    try:
        print(json.dumps(sign(**vars(parser.parse_args())), indent=2))
    except (up.UpdateError, OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
