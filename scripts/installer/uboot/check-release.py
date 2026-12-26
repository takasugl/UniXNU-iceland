#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify an offline Ed25519 package and exercise the actual C loader in memory.

The host boot callback records the selected slot. It never executes the
payload. Only an explicitly supplied local release and public key are read.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

import test_maint as harness

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iceland_update as updates


def run(folder, public_key, repo):
    record = updates.verify(folder, current=32, public_key=public_key, repo=repo)
    with updates._regular(folder / 'boot.img', record['size'], record['size']) as stream:
        image = stream.read(record['size'] + 1)
    with updates._regular(folder / 'manifest.json', updates.MAX_MANIFEST) as stream:
        raw = stream.read(updates.MAX_MANIFEST + 1)
    with updates._regular(folder / 'manifest.sig', 64, 64) as stream:
        sig = stream.read(65)
    updates._authenticate(raw, sig, public_key)
    payload = {k: v for k, v in record.items() if k not in ('directory', 'path', 'status')}
    if (raw != updates._canonical(payload) or len(image) != payload['size'] or
            hashlib.sha256(image).hexdigest() != payload['sha256']):
        raise ValueError('package changed during verification')
    t = harness.MaintTests
    t.repo = repo
    t.setUpClass()
    try:
        case = t()
        case.setUp()
        rec = (1, payload['version'], len(image), harness.sha(image))
        ticket = harness.selector(2, harness.STOCK, rec, True)
        start = harness.TAIL
        case.blocks[start + 1] = harness.selector(1, harness.STOCK)
        case.blocks[start + 2] = case.blocks[start + 3] = ticket
        case.blocks[start + 512] = harness.frame(struct.pack('<I', len(raw)) + sig + raw)
        case.blocks[start + 200*256] = image
        case.assertEqual(case.boot(check=True), 4)
        case.assertEqual(case.writes, [])
        case.assertEqual(case.boot(), 1)
        case.assertEqual(case.writes, [(start + 3, 1)])
        case.assertEqual(case.blocks[start + 3], harness.ZERO)
        case.assertEqual(case.boot(), 0)
        case.assertEqual(case.writes, [(start + 3, 1)])
        case.blocks[start + 1] = harness.selector(3, rec)
        case.assertEqual(case.boot(), 1)
        print('PASS offline signature, C check, one trial ticket, fallback, confirmation')
    finally:
        t.doClassCleanups()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--public-key', required=True, type=Path)
    parser.add_argument('--repo', default=updates.REPO)
    args = parser.parse_args()
    run(args.folder, args.public_key, args.repo)
