# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline native audit callback for a signed immutable clone and ordered batches.

No file supplied here is updated. The expected head must remain independent
of the journal. Replay checks observed metadata transitions, not all APFS
extent ownership, native macOS commit ordering or power-failure durability.
"""
from contextlib import contextmanager
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile

import live_journal as journal
import rehearse_frozen_boot as boot
import test_frozen_audit as base

store = boot.fs.store
require = boot.require


def _binary(folder):
    exe = folder/'live-native'
    libs = [] if sys.platform == 'darwin' else ['-lcrypto']
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-fno-exceptions', '-fno-rtti', '-DICELAND_TRIAL_REPLAY',
                    '-I', base.disk.CORE / 'drivers/RamBlock', base.HERE / 'test_frozen_audit.cpp',
                    *libs, '-o', exe], cwd=folder, check=True, timeout=60)
    return exe


def _run(exe, installed, raw, index, source, batches):
    journal.initial(source)
    require(type(batches) is tuple and len(batches) <= journal.MAX_BATCHES, 'invalid history')
    chunks = []
    rows = 0
    xid = source.xid
    for role, records in batches:
        require(type(role) is str and role in ('Data', 'VM'), 'invalid role')
        xid = journal._checkpoint(source, xid, records)
        n = len(records)//journal.RECORD
        rows += n
        require(rows <= journal.MAX_TOTAL, 'history too long')
        chunks.extend((struct.pack('<QQ', 1 if role == 'Data' else 3, n), records))
    header = struct.pack('<Q48s48s16sQQQQ', boot.fs.BLOCKS, bytes.fromhex(source.index_sha384),
                         bytes.fromhex(source.map_sha384), source.container.bytes,
                         source.generation, source.xid, len(raw), len(index))
    data = b''.join((header, raw, index, struct.pack('<QQ', len(batches), rows), *chunks))
    with store._source(installed, store.STORE_BYTES) as (fd, _):
        result = subprocess.run([exe, str(fd)], cwd=exe.parent, input=data, pass_fds=(fd,),
                                stdout=subprocess.PIPE, timeout=1800)
    require(result.returncode == 0 and result.stdout == f'{xid}\nfrozen audit complete\n'.encode(),
            'native rejection of base or ordered transactions')
    return xid


@contextmanager
def checked(installed: Path, disk: Path, raw: bytes, proof):
    """Bind one verified copy to a callback. The caller supplies trusted scope."""
    require(type(raw) is bytes and type(proof.index) is bytes, 'need immutable inputs')
    pin, digest = boot.verify(raw, proof)
    with store._source(installed, store.STORE_BYTES) as (fd, stamp), tempfile.TemporaryDirectory() as tmp:
        # Two copies could agree on the same damage in an unvisited
        # Data extent. Bind the entire lower before deriving a new identity.
        expected = boot.fs.build(installed, pin, proof.scope.generation, proof.scope.container, proof.xid)
        require(expected == proof.index, 'different signed physical inventory')
        store._stable(fd, installed, stamp)
        identity = store.verify(disk, installed)['disk_identity']
        source = journal.Source(identity, pin.hex(), digest.hex(), proof.scope.generation,
                                proof.scope.container, proof.xid)
        journal.initial(source)
        exe = _binary(Path(tmp))

        def audit(expected, batches):
            require(type(expected) is journal.Source and expected == source, 'different journal base')
            store._stable(fd, installed, stamp)
            xid = _run(exe, installed, raw, proof.index, source, batches)
            store._stable(fd, installed, stamp)
            return xid

        store._stable(fd, installed, stamp)
        yield source, audit
