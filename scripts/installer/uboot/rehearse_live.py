# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline OPD2513 Data/VM recovery or isolated volatile XNU compilation.

For append/check, send the independently accepted encoded head on stdin
(only --new may start with no head) and collect the candidate on stdout.
Never pipe a candidate directly into a trusted record. The external caller
must serialize operations, verify readback and adopt against the old head.
Use private regular disk clones only. No device or installation action.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid

import build_live_trial as trial
import live_journal as journal
import live_native as native
import live_recovery as recovery

boot = trial.boot


def read_head(stream):
    return journal.decode(stream.read(journal._HEAD.size+49))


def run(*, installed, disk, raw, proof, directory, head, role=None, trace=None, trace_sha256=None):
    append = role is not None
    boot.require(append == (trace is not None) == (trace_sha256 is not None)
                 and (append or head is not None), 'missing role, trace, digest or accepted head')
    if append:
        boot.require(role in ('Data','VM'), 'only Data or VM traces')
        records = boot.signed.bounded(trace, journal.RECORD, journal.MAX_RECORDS*journal.RECORD)
        boot.require(hashlib.sha256(records).hexdigest() == trace_sha256, 'trace digest mismatch')
    with native.checked(installed,disk,raw,proof) as (source,audit):
        if head is None:
            with journal._private(directory, True) as fd:
                boot.require(not os.listdir(fd), 'fresh rehearsal requires an empty directory')
            head = journal.initial(source)
        if append:
            head = recovery.commit_verified(directory, source, head, role, records, audit=audit)
        else:
            recovery.recover_verified(directory, source, head, audit=audit)
    return journal.encode(head)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('installed','mapping','manifest','anchor','index','index-manifest'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--anchor-sha256', required=True)
    parser.add_argument('--generation', type=int, required=True)
    parser.add_argument('--container', type=uuid.UUID, required=True)
    parser.add_argument('--xid', type=int, required=True)
    actions = parser.add_subparsers(dest='action', required=True)
    build = actions.add_parser('compile')
    build.add_argument('--tree', type=Path, required=True)
    build.add_argument('--reference', type=Path, required=True)
    build.add_argument('--mount-timeout', action='store_true',
                       help='compile the RAM-only 15 minute mount timer, cancelled before launchd')
    check, append = actions.add_parser('check'), actions.add_parser('append')
    for sub in (check, append):
        sub.add_argument('--disk', type=Path, required=True)
        sub.add_argument('--directory', type=Path, required=True)
    append.add_argument('--new', action='store_true')
    append.add_argument('--role', choices=('Data','VM'), required=True)
    append.add_argument('--trace', type=Path, required=True)
    append.add_argument('--trace-sha256', required=True)
    args = parser.parse_args()
    scope = boot.signed.Scope(args.anchor_sha256, args.generation, args.container, args.xid)
    bounded = boot.signed.bounded
    raw = bounded(args.mapping, 272, boot.signed_map.MAX_MAP)
    index = bounded(args.index, 224, boot.fs.MAX_INDEX)

    def envelope(path, data):
        n = 544+32*((len(data)+4095)//4096)
        return bounded(path,n,n)

    proof = boot.Proof(scope, bounded(args.anchor,395,395), envelope(args.manifest,raw),
                       index, envelope(args.index_manifest,index), args.xid)
    if args.action == 'compile':
        print(json.dumps(trial.rehearse(args.tree, args.reference, args.installed, raw, proof,
                                        mount_timeout=args.mount_timeout)))
        return
    if sys.stdout.isatty() or (not getattr(args,'new',False) and sys.stdin.isatty()):
        parser.error('use private head streams outside the terminal')
    add = args.action == 'append'
    head = None if add and args.new else read_head(sys.stdin.buffer)
    extra = dict(role=args.role, trace=args.trace, trace_sha256=args.trace_sha256) if add else {}
    candidate = run(installed=args.installed, disk=args.disk, raw=raw, proof=proof,
                    directory=args.directory, head=head, **extra)
    sys.stdout.buffer.write(candidate)
    sys.stdout.buffer.flush()


if __name__ == '__main__':
    main()
