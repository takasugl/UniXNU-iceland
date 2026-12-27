# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Feed bounded, authenticated ICESTR01 batches to IcelandVolumeStage.

The caller verifies and freezes the base and acquires a new, isolated target.
The receiver must independently bind the same trusted index, verify every
batch before writing, and check all gaps and rows before committing. start
is only a transport hint. No successful return from here authorizes boot.
"""
import hashlib
from pathlib import Path

import rehearse_frozen_boot as boot

fs = boot.fs
store = fs.store
require = boot.require


def stream(source: Path, raw: bytes, proof, deliver, *, start=0, limit=256):
    require(type(raw) is bytes and type(proof) is boot.Proof and type(proof.index) is bytes,
            'immutable map and index required')
    require(type(start) is int and type(limit) is int and 1 <= limit <= 1024, 'batch parameters')
    boot.verify(raw, proof)
    rows = memoryview(proof.index)[fs.HEADER.size:]
    count = len(rows)//fs.ENTRY.size
    require(0 <= start < count, 'bad resume offset')
    with store._source(Path(source), store.STORE_BYTES) as (fd, stamp):
        for first in range(start, count, limit):
            stop = min(count, first+limit)
            view = rows[first*fs.ENTRY.size:stop*fs.ENTRY.size]
            chunks = []
            for index, expected in fs.ENTRY.iter_unpack(view):
                at = index*fs.CHUNK
                require(at < fs.END, 'out of bounds')
                data = store._read(fd, at, min(fs.CHUNK, fs.END-at))
                require(hashlib.sha384(data).digest() == expected, 'base changed')
                chunks.append(data)
            store._stable(fd, Path(source), stamp)
            batch = b''.join(chunks)
            chunks.clear()
            written = deliver(first, stop-first, batch)
            require(type(written) is int and written == len(batch), 'missing transfer receipt')
            del batch
            store._stable(fd, Path(source), stamp)
    return count
