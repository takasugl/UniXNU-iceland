#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Prepare a distribution ADT from a clean, local UniXNU build.

    python3 -B iceland_adt.py INPUT.adt NEW.adt

Use only the public OPD2513 board, sm8850, arm64e and 26C5035r profiles.
The CLI accepts exactly their generated ADT with Data, TrustCache and GpuAddon
enabled, except for the two /chosen values. It never imports a donor image.
No personal identity or seed is needed to generate the input. A temporary
nonzero test value is sufficient for the upstream unique_chip_id argument.

For a profile change, regenerate from the reviewed public sources as in
test_iceland_adt._public_source. Compare the two zeroed trees property by
property. Review all other changes, including added keys, before updating
PUBLIC_SHA256 and the test size. Never refresh the pin from an installed
image. The in-memory structural checks also work with separately reviewed,
signed releases. They alone cannot establish a file's provenance.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import tempfile


# The two reviewed profiles differ only in /chosen/{dram-base,dram-size}.
# Keep the memory map from the input. Never convert between kernel layouts.
PUBLIC_SHA256 = frozenset((
    '03ac14be27833533a1826561b759d252e90f57c5233df1eedded0c6c7124f1f6',  # high DDR
    'f0d98c513e1fae7ebecbf3aecf2e4e0d04e0b81db412456da85dfda3d5efce18',  # 12 GiB
))
MAX_ADT = 1 << 20
FIELDS = {b'random-seed': 256, b'unique-chip-id': 8}
ROOT, CHOSEN = b'device-tree', b'chosen'
NODE = struct.Struct('<II')
PROPERTY = struct.Struct('<32sI')


def _require(ok):
    if not ok:
        raise ValueError('invalid, ambiguous or non-template UniXNU ADT')


def _offsets(adt, *, chosen=None):
    """Parse the complete node stream as emitted by unixnu.devicetree.node()."""
    _require(type(adt) is bytes and 0 < len(adt) <= MAX_ADT and len(adt) % 4 == 0)
    found = {}
    pos = 0

    def node(parents):
        nonlocal pos
        _require(len(parents) <= 16 and pos + NODE.size <= len(adt))
        count, children = NODE.unpack_from(adt, pos)
        pos += NODE.size
        _require(1 <= count <= 256 and children <= 256)
        keys = set()
        for i in range(count):
            _require(pos + PROPERTY.size <= len(adt))
            raw, length = PROPERTY.unpack_from(adt, pos)
            pos += PROPERTY.size
            key = raw.rstrip(b'\0')
            _require(0 < len(key) <= 31 and key not in keys and (key == b'name') == (i == 0)
                     and re.fullmatch(rb'[!-~]+', key) and b'/' not in key)
            keys.add(key)
            end = pos + length
            aligned = (end + 3) & ~3
            _require(aligned <= len(adt) and not any(adt[end:aligned]))
            if i == 0:
                _require(2 <= length <= 64 and adt[end - 1] == 0)
                name = adt[pos:end - 1]
                _require(re.fullmatch(rb'[!-~]+', name) and b'/' not in name and name not in (b'.', b'..'))
                _require((name == ROOT) == (not parents) and (name != CHOSEN or parents == (ROOT,)))
            elif key in FIELDS:
                _require(parents == (ROOT,) and name == CHOSEN and key not in found and length == FIELDS[key])
                found[key] = pos
            if chosen is not None and parents == (ROOT,) and name == CHOSEN:
                chosen[key] = (pos, end)
            pos = aligned
        siblings = set()
        for _ in range(children):
            child = node((*parents, name))
            _require(child not in siblings)
            siblings.add(child)
        return name

    node(())
    _require(pos == len(adt) and found.keys() == FIELDS.keys())
    return found


def require_unique(esp):
    """Match U-Boot's unaligned byte scan, including duplicate headers outside the ADT."""
    _require(isinstance(esp, (bytes, bytearray, memoryview)))
    view = memoryview(esp)
    _require(view.c_contiguous)
    view = view.cast('B')
    for key, size in FIELDS.items():
        matches = re.finditer(re.escape(key.ljust(32, b'\0')), view)
        match = next(matches, None)
        _require(match is not None and next(matches, None) is None)
        start = match.end()
        _require(view[start:start + 4 + size] == struct.pack('<I', size) + bytes(size))


def require_template(adt: bytes):
    """Validate the unique /chosen path, both placeholders and the entire stream."""
    _offsets(adt)
    require_unique(adt)


def template(adt: bytes) -> bytes:
    """Clear only the two payloads. The input is not modified."""
    targets = _offsets(adt)
    out = bytearray(adt)
    for key, pos in targets.items():
        _require(adt.count(key.ljust(32, b'\0')) == 1)
        out[pos:pos + FIELDS[key]] = bytes(FIELDS[key])
    result = bytes(out)
    require_template(result)
    return result


def publish(source, destination):
    """Atomically publish a new file. Reject device paths and unrelated trees."""
    source, destination = Path(source), Path(destination)
    if os.path.lexists(destination):
        raise FileExistsError('ADT output must be a new file')
    before = source.lstat()
    _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_ADT)
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        _require(os.path.samestat(before, os.fstat(fd)))
        data = stream.read(MAX_ADT + 1)
        _require(len(data) == before.st_size)
    result = template(data)
    if hashlib.sha256(result).hexdigest() not in PUBLIC_SHA256:
        raise ValueError('not the reviewed OPD2513 public ADT profile')
    with tempfile.NamedTemporaryFile(dir=destination.parent) as out:
        _require(out.write(result) == len(result))
        out.flush()
        os.fsync(out.fileno())
        out.seek(0)
        _require(out.read() == result)
        os.link(out.name, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    try:
        publish(args.source, args.destination)
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
