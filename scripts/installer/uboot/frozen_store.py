# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only physical index for a previously audited, quiescent store clone.

Build never signs. The verifier authenticates the index, not a live disk.
Readers must compare every requested chunk with this authenticated snapshot,
including exact zero checks for absent entries. No mount authority or tail I/O.
"""
import ctypes as c
import hashlib
import io
from pathlib import Path
import struct
import sys
from typing import NamedTuple, TYPE_CHECKING
import uuid

import signed_map

if TYPE_CHECKING:
    from rehearse_signed_boot import Scope

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iceland_store as store
from iceland_layout import require
from iceland_volume_update import BASE

HEADER = struct.Struct('<8sIIQQQ16s48sQ')
ENTRY = struct.Struct('<Q48s')
BLOCKS = 2393 + 78381056
CHUNK_PAGES = 32
CHUNK = CHUNK_PAGES * 4096
END = BLOCKS * 4096
CHUNKS = (BLOCKS + CHUNK_PAGES - 1) // CHUNK_PAGES
MAX_INDEX = HEADER.size + CHUNKS * ENTRY.size
ZERO = bytes(CHUNK)
ZERO_HASH = hashlib.sha384(ZERO).digest()
LAST_ZERO_HASH = hashlib.sha384(ZERO[:END - (CHUNKS-1)*CHUNK]).digest()


class Proof(NamedTuple):
    # Shared by the CLI and storage builder even when one runs as __main__.
    scope: 'Scope'
    anchor: bytes
    manifest: bytes
    index: bytes
    index_manifest: bytes
    xid: int


def _scope(pin, generation, identity, xid):
    require(type(pin) is bytes and len(pin) == 48 and any(pin), 'expected a separate ICEMAP01 pin')
    require(type(generation) is int and 0 < generation < 1 << 64, 'invalid generation')
    require(type(identity) is uuid.UUID and identity.int, 'invalid main container UUID')
    require(type(xid) is int and 0 < xid < (1 << 64)-1, 'invalid checkpoint')
    return (b'ICESTR01', 1, CHUNK_PAGES, BLOCKS, generation, xid, identity.bytes, pin)


def _allocated(fd):
    # Expand each extent to chunk boundaries once. A second extent inside
    # that same chunk was already included by the previous physical read.
    cursor = 0
    for start, stop in store._extents(fd, 0, END):
        require(0 <= start < stop <= END, 'extent outside indexed store')
        past = (stop + CHUNK - 1) // CHUNK
        for index in range(max(start // CHUNK, cursor), past):
            offset = index * CHUNK
            size = min(CHUNK, END-offset)
            data = store._read(fd, offset, size)
            if data != ZERO[:size]:
                yield index, data
        cursor = past


def build(installed: Path, pin: bytes, generation: int, identity: uuid.UUID, xid: int) -> bytes:
    """Index physical bytes regardless of visibility in the presence bitmap."""
    scope = _scope(pin, generation, identity, xid)
    require(store.PAGE == 4096 and store.PAYLOAD_OFFSET + store.DISK_BYTES == END
            and BASE == 2393 + 262400, 'unexpected OPD2513 geometry')
    with store._source(installed, store.STORE_BYTES) as (fd, _), io.BytesIO() as out:
        out.write(bytes(HEADER.size))
        count, header, primary = 0, False, False
        for index, data in _allocated(fd):
            if not index:
                present, = struct.unpack_from('<Q', data, 80)
                require(data[:4096] == store.store_header(store.PAGES, present), 'wrong store header')
                header = True
            if index == BASE // CHUNK_PAGES:
                offset = (BASE % CHUNK_PAGES) * 4096
                nx = data[offset:offset+4096]
                require(nx[32:36] == b'NXSB' and nx[72:88] == identity.bytes and
                        int.from_bytes(nx[16:24], 'little') == xid, 'different physical checkpoint')
                primary = True
            out.write(ENTRY.pack(index, hashlib.sha384(data).digest()))
            count += 1
        require(header and primary, 'missing store header or primary checkpoint')
        out.seek(0)
        out.write(HEADER.pack(*scope, count))
        return out.getvalue()


def verify(raw: bytes, manifest: bytes, anchor: bytes, generation: int,
           identity: uuid.UUID, xid: int, pin: bytes) -> bytes:
    """Authenticate a detached index against separately provisioned expectations."""
    scope = _scope(pin, generation, identity, xid)
    require(all(type(data) is bytes for data in (raw, manifest, anchor)), 'expected immutable bytes')
    rows, remainder = divmod(len(raw)-HEADER.size, ENTRY.size)
    require(not remainder and 2 <= rows <= CHUNKS and HEADER.unpack_from(raw) == (*scope, rows),
            'invalid index shape or scope')
    blocks = (len(raw)+4095) // 4096
    require(len(anchor) == 395 and len(manifest) == 544 + blocks*32, 'wrong anchor or envelope length')
    lib = signed_map._native()
    # Keep the borrowed hash table and independent key alive until the final block.
    envelope, key, view = c.create_string_buffer(manifest), c.create_string_buffer(anchor), signed_map._View()
    require(lib.vr_host_open(envelope, len(manifest), key, generation, c.byref(view)) == 0,
            'invalid index envelope')
    require(view.hashes and view.generation == generation and bytes(view.volume_uuid) == identity.bytes
            and view.image_bytes == len(raw) and view.block_count == blocks, 'index metadata mismatch')
    for index in range(blocks):
        block = raw[index*4096:(index+1)*4096]
        require(lib.vr_host_block(c.byref(view), index, block, len(block)) == 0,
                f'index block {index} mismatch')
    require(bytes(view.image_sha256) == hashlib.sha256(raw).digest(), 'index image digest mismatch')

    previous, primary = -1, False
    for index, digest in ENTRY.iter_unpack(memoryview(raw)[HEADER.size:]):
        require(previous < index < CHUNKS and (previous >= 0 or index == 0), 'invalid chunk order')
        zero = LAST_ZERO_HASH if index == CHUNKS-1 else ZERO_HASH
        require(digest != zero and any(digest), 'noncanonical chunk digest')
        primary |= index == BASE // CHUNK_PAGES
        previous = index
    require(primary, 'missing primary chunk')
    return hashlib.sha384(raw).digest()
