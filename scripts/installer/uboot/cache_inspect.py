# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only check of a quiescent 300 GiB partition clone after an uncertain commit.

Use the exact scope and index digest retained independently *before* the
transfer, and a trusted, already loaded receiver. Never infer expectations
from a clone, a cache or the proof itself. No device, repair or boot grant.
"""
from contextlib import closing
import hashlib
from pathlib import Path
import struct

import cache_handoff as flow
from cache_native import Receiver

store, fs, require = flow.store, flow.fs, flow.require


class Unconfirmed(ValueError):
    """No conclusion about the final write. Do not automatically retry it."""


class _Clone:
    def __init__(self, path, fd, stamp):
        self.path, self.fd, self.stamp = path, fd, stamp

    def guard(self):
        store._stable(self.fd, self.path, self.stamp)
        return True

    # Only a private regular file, with no associated installation workspace.
    def cache_mounted(self):
        return False

    def cache_detached(self):
        return self.guard()

    def read(self, at, n):
        require(not flow.overlap(at, n) and n <= fs.CHUNK and at%store.PAGE == n%store.PAGE == 0,
                'invalid row read')
        return store._read(self.fd, at, n)

    def zero(self, at, n, repair):
        require(repair is False and fs.CHUNK <= at < at+n <= fs.END
                and not at%fs.CHUNK and not n%store.PAGE, 'invalid gap read')
        return next(store._chunks(self.fd, at, at+n), None) is None

    def write(self, at, data):
        return False

    def sync(self):
        return False


def check(path, raw, proof, lib, *, scope, index_sha384):
    """Return a verified result or raise Unconfirmed. Never read the reserved tail."""
    try:
        require(type(scope) is flow.boot.signed.Scope and type(proof) is flow.boot.Proof
                and type(proof.scope) is type(scope) and scope == proof.scope
                and type(index_sha384) is str and type(proof.index) is bytes
                and len(proof.index) <= fs.MAX_INDEX
                and hashlib.sha384(proof.index).hexdigest() == index_sha384,
                'different installation record')
        # Verify with the caller's expectations, never the supplied proof's.
        trusted = proof._replace(scope=scope)
        path = Path(path)
        with store._source(path, store.STORE_BYTES) as (fd, stamp):
            clone = _Clone(path, fd, stamp)
            with closing(Receiver(lib, clone, raw, trusted)) as receiver:
                header = clone.read(0, store.PAGE)
                present, = struct.unpack_from('<Q', header, 80)
                require(present and header == store.store_header(store.PAGES, present),
                        'missing activation page')
                nx = flow.boot.signed._checkpoint(fd, scope)
                require(int.from_bytes(nx[16:24], 'little') == trusted.xid and receiver.check() is True,
                        'unconfirmed checkpoint or physical inventory')
        return dict(store_checked=True, index_sha384=index_sha384, xid=trusted.xid, boot_authorized=False)
    except (ValueError, OSError, TypeError, struct.error) as error:
        raise Unconfirmed('activation not confirmed, do not retry automatically') from error
