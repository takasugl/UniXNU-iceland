# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Hand off a verified, newly assembled store from inside its own partition.

The caller holds an exclusive new-install lease across this operation, including
before entering the cache context and after it exits. The target IO must guard
that lease, its geometry, backups, power and identity independently. Never use
for updates. No implicit cache acquisition, reboot, boot grant or recovery.
"""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import struct
import uuid

import volume_binding
import volume_stage

boot, fs = volume_stage.boot, volume_stage.fs
store, require = fs.store, boot.require
# Relative to the *new* unixnu partition. No absolute LUN offset here.
START, STOP = 64 << 30, 128 << 30


def overlap(at, length):
    require(type(at) is int and type(length) is int and 0 <= at < at+length <= fs.END,
            'invalid store interval')
    return at < STOP and START < at+length


def plan(raw, proof):
    require(type(raw) is bytes and type(proof) is boot.Proof and
            all(type(v) is bytes for v in (proof.index, proof.manifest, proof.index_manifest)),
            'expected immutable handoff inputs')
    pin, physical = boot.verify(raw, proof)
    require(proof.scope.minimum_xid == proof.xid and store.STORE_BYTES == 300 << 30 and
            START % fs.CHUNK == STOP % fs.CHUNK == 0 and
            store.PAYLOAD_OFFSET < START < STOP < fs.END < store.STORE_BYTES,
            'wrong initial store layout or checkpoint')
    rows = memoryview(proof.index)[fs.HEADER.size:]
    for number, _ in fs.ENTRY.iter_unpack(rows):
        at = number*fs.CHUNK
        require(not overlap(at, min(fs.CHUNK,fs.END-at)), 'signed store and cache overlap')
    return pin, physical, len(rows)//fs.ENTRY.size


def prerequisites(allow_network, scope, anchor, issue, record, region):
    """Before acquiring a partition or allocating a workspace."""
    require(allow_network is True, 'explicit network permission required')
    require(type(scope) is boot.signed.Scope and type(anchor) is bytes and len(anchor) == 395
            and hashlib.sha256(anchor).hexdigest() == scope.anchor_sha256 and callable(issue)
            and type(scope.container) is uuid.UUID and scope.container.int
            and type(scope.generation) is int and 0 < scope.generation < 1 << 64
            and type(scope.minimum_xid) is int and 0 < scope.minimum_xid < (1 << 64)-1
            and type(record) is dict, 'missing initial account or independent signing authority')
    import iceland_volume_files as files
    try:
        files._validate(record, region)
    except Exception:
        raise ValueError('invalid account settings') from None


@contextmanager
def from_apple(workspace, reference, mkapfs, apfsck, *, allow_network, scope, anchor,
               issue, record, region='zh_CN', progress=None):
    """Use only a caller-provisioned external issuer and a fresh private workspace."""
    prerequisites(allow_network,scope,anchor,issue,record,region)
    import iceland_volume_cache as cache
    with workspace() as root:
        dest = Path(root)/'first-install'
        result = cache.prepare_from_apple(dest, reference, mkapfs, apfsck, allow_network=True,
                                          record=record, region=region, progress=progress)
        require(result['checkpoint'] == scope.minimum_xid, 'wrong assembled checkpoint')
        raw, proof = volume_binding.bind(dest/'disk', dest/'store', reference,
                                          disk_identity=result['storage']['disk_identity'],
                                          scope=scope, anchor=anchor, issue=issue)
        yield dest/'store', raw, proof


def _state(io, mounted):
    require(io.guard() is True and io.cache_mounted() is mounted and
            io.cache_detached() is (not mounted), 'missing lease or ambiguous cache attachment')


def transfer(acquire, io, lib, *, receiver=None, limit=256, progress=None):
    """Transfer once in order. A failed or ambiguous commit requires separate inspection."""
    if receiver is None:
        from cache_native import Receiver
        receiver = Receiver
    require(type(limit) is int and 1 <= limit <= 1024, 'invalid batch limit')
    emit = progress or (lambda _: None)
    _state(io, False)
    session = None
    sealed = False
    try:
        with acquire() as (source, raw, proof):
            _state(io, True)
            source = Path(source)
            pin, index, count = plan(raw, proof)
            with store._source(source, store.STORE_BYTES) as (fd, stamp):
                s = proof.scope
                require(fs.build(source, pin, s.generation, s.container, proof.xid) == proof.index,
                        'cache source inventory mismatch')
                header = store._read(fd, 0, store.PAGE)
                present, = struct.unpack_from('<Q', header, 80)
                require(present and header == store.store_header(store.PAGES, present),
                        'missing or unrecognized source header')
                store._stable(fd, source, stamp)
                _state(io, True)
                session = receiver(lib, io, raw, proof)
                emit('transfer')
                require(volume_stage.stream(source, raw, proof, session.put, limit=limit) == count,
                        'incomplete cache transfer')
                _state(io, True)
                emit('readback')
                require(session.seal(header) is True, 'cache readback failed')
                store._stable(fd, source, stamp)
            sealed = True
        # Even a context manager suppressing a failed transfer must not publish.
        require(sealed, 'cache handoff failed')
        _state(io, False)
        emit('commit')
        require(session.finish(header) is True, 'activation incomplete, inspect before retry')
        _state(io, False)
        require(session.check() is True, 'final readback failed')
        _state(io, False)
        return dict(chunks=count, index_sha384=index.hex(), xid=proof.xid,
                    store_checked=True, boot_authorized=False)
    finally:
        if session is not None:
            session.close()
