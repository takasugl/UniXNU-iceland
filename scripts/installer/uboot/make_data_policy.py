#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Generate a new, private OPD2513 first-install storage policy from a clean BASE.dbr.

Use the audited output of iceland_clean.py seed. No device or account input.
The caller must use the generated header when rebuilding the resume-only driver.
"""
import argparse
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_clean as clean
import iceland_layout as layout
from iceland_layout import require
from iceland_probe import digest, regular

TEMPLATE = HERE / 'IcelandDataPolicy.h.in'
TEMPLATE_SHA256 = '96db2ea1699ff20148b7aca34b2ca6066a75f0b78929598b974847a71e00ebf4'


def _array(data):
    require(len(data) == 32 and any(data), 'invalid policy identity')
    return b',\n    '.join(b','.join(b'0x%02x' % x for x in data[i:i + 16]) for i in (0, 16))


def render(seed: bytes) -> bytes:
    template = regular(TEMPLATE, 16384, exact=False)
    require(digest(template) == TEMPLATE_SHA256, 'unreviewed OPD2513 first-install policy')
    require((layout.BLOCK, layout.MACOS_FIRST, layout.MACOS_LAST, layout.ROOT_BLOCKS,
             layout.DATA_PAGES, layout.METADATA_BLOCKS) ==
            (4096, 45801216, 124444415, 4264192, 74186752, 2265), 'unexpected storage layout')
    # The shared clean-image validator checks the packed extents, APFS checksums,
    # capacity and volume UUID and rejects the previous installation identity.
    sid, _, _ = clean._unpack(seed)
    root = clean.root_header()
    layout.check_root(root)
    require(template.count(b'@SEED_BYTES@') == template.count(b'@ROOT_BYTES@') == 1,
            'invalid policy placeholders')
    return template.replace(b'@SEED_BYTES@', _array(bytes.fromhex(sid))).replace(
        b'@ROOT_BYTES@', _array(root[-32:]))


def generate(source: Path, output: Path) -> None:
    require(not any((d / '.git').exists() for d in output.resolve().parents),
            'choose a new output outside the source tree')
    header = render(regular(source, layout.packed.MAX_INPUT, exact=False))
    clean._publish(output, lambda stream: stream.write(header))
    require(regular(output, len(header)) == header, 'generated policy readback mismatch')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        generate(args.seed, args.output)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
