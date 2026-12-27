# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline OPD2513 preflight with independently supplied owner expectations.

Verify the entire ICEMAP01 envelope, inspect the corresponding unmounted
container and partially link the disposable read-only XNU trial. No signing,
persistent trust, installation, device access or boot authorization.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
from typing import NamedTuple
import uuid

import rehearse_xnu_mounts as mounts
import signed_map
import test_boot_audit as audit

store = audit.store
require = mounts.audit.require


class Scope(NamedTuple):
    # Provision all four expectations independently of the untrusted inputs.
    anchor_sha256: str
    generation: int
    container: uuid.UUID
    minimum_xid: int


def bounded(path, low, high):
    size = path.lstat().st_size
    require(low <= size <= high, 'unexpected input length')
    with store._source(path, size) as (fd, _):
        return store._read(fd, 0, size)


def _checkpoint(fd, scope):
    offset = store.PAYLOAD_OFFSET + audit.update.FIRST*store.PAGE
    primary = store._read(fd, offset, store.PAGE)
    require(primary[32:36] == b'NXSB' and primary[72:88] == scope.container.bytes,
            'different live APFS container')
    xid = int.from_bytes(primary[16:24], 'little')
    require(type(scope.minimum_xid) is int and 0 < scope.minimum_xid <= xid < (1 << 64)-1,
            'unacceptable checkpoint')
    # Only a preliminary rejection. The native audit checks the visible
    # primary, ring, protected allocations and all four volume identities.
    return primary


def rehearse(tree, reference, installed, raw, manifest, anchor, scope):
    require(type(anchor) is bytes and len(anchor) == 395 and
            hashlib.sha256(anchor).hexdigest() == scope.anchor_sha256, 'untrusted anchor')
    pin = signed_map.verify(raw, manifest, anchor, scope.generation, scope.container)
    require(pin == hashlib.sha384(raw).digest(), 'wrong signed map digest')
    temp = Path(tempfile.gettempdir()).resolve()
    require(not any((p / '.git').exists() for p in (temp, *temp.parents)),
            'choose a private scratch directory outside Git')
    with store._source(installed, store.STORE_BYTES) as (fd, identity), \
            tempfile.TemporaryDirectory(dir=temp) as work:
        old = _checkpoint(fd, scope)
        # The signed bytes are frozen here. Never reopen a path supplied
        # for the original map, including while building the read-only pair.
        mapping = Path(work) / 'checked.map'
        with mapping.open('xb') as handle:
            require(handle.write(raw) == len(raw), 'short scratch write')
        result = audit.maps.verify_store(reference, mapping, pin.hex(), installed)
        require(result.get('matched') is True and result.get('boot_authorized') is False and
                result.get('map_sha384') == pin.hex(), 'inventory mismatch')
        store._stable(fd, installed, identity)
        code, status = audit.invoke_open(audit.binary(work), fd, raw, pin)
        require(code == 0 and status == 'read-only audit complete', 'store audit rejected: '+status)
        store._stable(fd, installed, identity)
        require(old == _checkpoint(fd, scope), 'checkpoint changed during audit')
        report = mounts.rehearse(tree, mapping=mapping, pin=pin.hex())
        require(report.get('xnu_partial_linked') is True and report.get('storage_pair_linked') is True
                and report.get('required_provider') == 'iceland_verified_apfs_role'
                and all(report.get(key) is False for key in ('linked', 'boot_authorized', 'device_tested')),
                'unexpected trial status')
        require(old == _checkpoint(fd, scope), 'checkpoint changed during partial link')
        return dict(report, signed_map_checked=True, inventory_checked=True, store_checked=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('tree', 'reference', 'installed', 'mapping', 'manifest', 'anchor'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--anchor-sha256', required=True)
    parser.add_argument('--generation', type=int, required=True)
    parser.add_argument('--container', type=uuid.UUID, required=True)
    parser.add_argument('--minimum-xid', type=int, required=True)
    args = parser.parse_args()
    scope = Scope(args.anchor_sha256, args.generation, args.container, args.minimum_xid)
    raw = bounded(args.mapping, 272, signed_map.MAX_MAP)
    size = 544 + 32*((len(raw)+4095)//4096)
    report = rehearse(args.tree, args.reference, args.installed, raw,
                      bounded(args.manifest, size, size), bounded(args.anchor, 395, 395), scope)
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
