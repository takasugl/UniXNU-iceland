# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bind one verified unified assembly to an independent local VerifiedRoot issuer.

Use the disk identity returned directly by the clean assembler, not a digest
read from the candidate directory. The issuer, generation, exact checkpoint,
container and public anchor pin must be provisioned independently. The issuer
receives only measured tables and their scope. Never accept self-signed media.
This supplies an input to the immutable driver build, not a boot decision.
"""
import hashlib
from pathlib import Path
import tempfile
import uuid

import rehearse_frozen_boot as boot
import iceland_volume_map as maps

require, fs = boot.require, boot.fs
store = fs.store


def bind(disk, installed, reference, *, disk_identity, scope, anchor, issue):
    """Return (map, proof). Never write the source, store, keys or credentials."""
    require(type(scope) is boot.signed.Scope and type(anchor) is bytes and len(anchor) == 395
            and hashlib.sha256(anchor).hexdigest() == scope.anchor_sha256 and callable(issue),
            'independent signing authority required')
    xid = scope.minimum_xid
    require(type(scope.container) is uuid.UUID and scope.container.int and
            type(xid) is int and 0 < xid < (1 << 64)-1 and
            type(scope.generation) is int and 0 < scope.generation < 1 << 64, 'invalid binding scope')
    require(type(disk_identity) is str and len(disk_identity) == 64
            and all(c in '0123456789abcdef' for c in disk_identity) and disk_identity != '0'*64,
            'missing independent assembly identity')
    disk, installed = Path(disk), Path(installed)
    with store._source(disk, store.DISK_BYTES) as (src, original), \
            store._source(installed, store.STORE_BYTES) as (fd, stamp):
        def stable():
            store._stable(src, disk, original)
            store._stable(fd, installed, stamp)

        # This is an initial binding, not a permissive minimum or a rebase.
        nx = boot.signed._checkpoint(fd, scope)
        require(int.from_bytes(nx[16:24], 'little') == xid, 'wrong initial checkpoint')
        require(store.verify(disk, installed)['disk_identity'] == disk_identity,
                'assembled contents changed')
        raw, report = maps.inventory(reference, disk)
        pin = hashlib.sha384(raw).digest()
        require(report.get('format') == 'ICEMAP01' and report.get('boot_authorized') is False
                and report.get('map_sha384') == pin.hex(), 'invalid protected inventory')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'allocations'
            path.write_bytes(raw)
            checked = maps.verify_store(reference, path, pin.hex(), installed)
            require(checked.get('matched') is True and checked.get('boot_authorized') is False
                    and checked.get('map_sha384') == pin.hex(), 'different protected store')
        index = fs.build(installed, pin, scope.generation, scope.container, xid)
        stable()
        first = issue(raw, scope.generation, scope.container)
        stable()
        require(boot.signed_map.verify(raw, first, anchor, scope.generation, scope.container) == pin,
                'unverified source map')
        second = issue(index, scope.generation, scope.container)
        stable()
        proof = boot.Proof(scope, anchor, first, index, second, xid)
        boot.verify(raw, proof)
        return raw, proof
