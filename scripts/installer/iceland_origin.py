# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Authenticate a first-install origin without trusting hashes read from the device.

The source of trust is the pinned public key. The original signed template is
reconstructed in memory from the two U-Boot streams, not from a device-supplied
digest. The original stock B image is independently pinned. No user Data, disk
I/O or global changes to older boot-image allowlists are required here.
"""
import hashlib
import io
import json
import re
import struct
import zlib

import iceland_firstboot as fb
import iceland_media as media
import iceland_update as update
from iceland_layout import BLOCK, require
from iceland_probe import _inflate, digest


def proof(raw: bytes, sig: bytes, public_key) -> dict:
    """Authenticate exactly the canonical first-install manifest accepted by media.board."""
    require(type(raw) is bytes and type(sig) is bytes, 'expected binary deployment proof')
    update._authenticate(raw, sig, public_key)
    doc = json.loads(raw.decode('utf-8'), object_pairs_hook=update._unique)
    require(type(doc) is dict and update._canonical(doc) == raw
            and {k: v for k, v in doc.items() if k != 'files'} == media.TARGET
            and type(doc.get('files')) is dict and set(doc['files']) == set(media.BOARD),
            'invalid first-install manifest')
    for name, limit in media.BOARD.items():
        pair = doc['files'][name]
        require(type(pair) is list and len(pair) == 2 and type(pair[0]) is int
                and 0 < pair[0] <= limit and type(pair[1]) is str and re.fullmatch('[0-9a-f]{64}', pair[1]),
                'invalid first-install file entry')
    return doc


def _recover(boot_b, template_size, kit_size, kit_sha):
    # Signed stream length bounds the two reads. Do not use a gzip end marker
    # to infer where arbitrary Android metadata or padding might begin.
    m = fb.M
    require(type(boot_b) is bytes and len(boot_b) == 96 * m, 'wrong boot_b size')
    left, = struct.unpack_from('<I', boot_b, 8)
    right = template_size - fb.FRAME.size - left
    require(0 < left < m - BLOCK and 39 * m < right < 92 * m, 'bad resident stream bounds')
    loader = boot_b[BLOCK:BLOCK + left]
    packed = boot_b[m:40*m] + boot_b[42*m:3*m + right]
    total = fb.SHIM + fb.UEFI + fb.ESP
    raw, used = _inflate(packed, total)
    require(used == right and len(raw) == total, 'wrong resident BootShim size')
    _, kernel, seed = fb._payload_files(memoryview(raw)[fb.SHIM + fb.UEFI:])
    frame = fb.FRAME.pack(fb.MAGIC, left, right, kit_size, bytes.fromhex(kit_sha),
                          hashlib.sha256(kernel).digest(), hashlib.sha256(seed).digest())
    return frame + loader + packed


def verify(raw: bytes, sig: bytes, public_key, boot_b: bytes, stock_b: bytes, kit: bytes) -> dict:
    """Verify the signed template and the entire installed boot_b, including ABL metadata."""
    files = proof(raw, sig, public_key)['files']
    size, sha = files['resident.img']
    require(type(kit) is bytes and len(kit) == size and kit.startswith(b'ANDROID!') and digest(kit) == sha,
            'resident Linux kit changed')
    fb._stock(stock_b, fb.STOCK_B_SHA256, (fb.STOCK_B_SHA256,))
    length, expected = files['template.bin']
    template = _recover(boot_b, length, size, sha)
    loader, packed, seed, report = fb._checked(template, expected)
    require(fb.assemble(stock_b, loader, packed) == boot_b, 'installed boot_b differs from signed origin')
    installed = digest(boot_b)
    return dict(report, seed=seed, installed=installed, boot_b_sha256=installed,
                base=fb.STOCK_B_SHA256, size=size, kit=sha)


def validate_update(payload: bytes, seed_id: str) -> None:
    """Require the authenticated direct-boot update to resume this installation's Data.

    The caller is responsible for checking the update signature and version floor.
    This check binds the actual decoded kernel, FAT configuration and seed.
    """
    require(type(payload) is bytes and 3 * BLOCK <= len(payload) <= update.LIMITS['boot']
            and not len(payload) % BLOCK, 'wrong update size')
    try:
        update._check_boot(io.BytesIO(payload), len(payload))
    except (update.UpdateError, zlib.error, struct.error) as error:
        raise ValueError('invalid direct-boot update') from error
    length, = struct.unpack_from('<I', payload, 8)
    total = fb.SHIM + fb.UEFI + fb.ESP
    raw, _ = _inflate(payload[BLOCK:BLOCK + length], total)
    require(len(raw) == total, 'wrong update payload length')
    config, kernel, seed = fb._payload_files(memoryview(raw)[fb.SHIM + fb.UEFI:])
    fb._check_config(config)
    require(fb.verify_kernel(kernel, seed) == seed_id, 'update belongs to a different Data seed')
