#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Boot rollback evidence for OPD2513. Never writes a partition.

A backup holds boot_b and read-only evidence (LUN0 GPTs, SHNGROOT header,
SHNGDATA header and bitmap). It contains neither user pages nor an Android
image. Keep the returned manifest digest independently of the directory.
No restore command exists. A passing preflight still does not enable writes.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import struct
import time
import uuid

from iceland_probe import (ANDROID_SHA256, DISK_BYTES, SNAPSHOT, capture, digest,
                           probe, regular, require, source_args, validate_snapshot)

FORMAT = 'iceland-boot-rollback-v1'
MANIFEST = 'manifest.json'


def _storage(parent_fd, simulated):
    if simulated:
        return 'simulation'
    device = os.fstat(parent_fd).st_dev
    number = f'{os.major(device)}:{os.minor(device)}'
    fs = {line.split(' - ', 1)[1].split()[0]
          for line in Path('/proc/self/mountinfo').read_text().splitlines()
          if line.split()[2] == number}
    if fs in ({'ramfs'}, {'tmpfs'}, {'rootfs'}):
        return 'volatile-ram'
    path = (Path('/sys/dev/block') / number).resolve(strict=True)
    require(len(fs) == 1 and any(re.fullmatch('usb[0-9]+', p) for p in path.parts)
            and not any('ufs' in p.lower() for p in path.parts),
            'live backups require external USB storage or RAM staging')
    return 'usb'


def _write_new(folder_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder_fd)
    with os.fdopen(fd, 'wb') as stream:
        require(stream.write(data) == len(data), 'short backup write')
        stream.flush()
        os.fsync(stream.fileno())


def create_backup(destination, simulate=None):
    """Capture from the requested source now. A new directory is mandatory."""
    dest = Path(destination)
    require(dest.name not in ('', '.', '..'), 'specify a new backup directory')
    report, files = capture(simulate)
    require(report['boot_environment'] == 'uboot-ram', 'use the offline U-Boot RAM environment')
    parent = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        storage = _storage(parent, simulate is not None)
        os.mkdir(dest.name, mode=0o700, dir_fd=parent)
        folder = os.open(dest.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            require(os.fstat(folder).st_dev == os.fstat(parent).st_dev, 'backup directory replaced')
            hashes = {name: digest(data) for name, data in files.items()}
            for name, data in files.items():
                _write_new(folder, name, data)
            # A torn capture or failed readback must never get a complete manifest.
            require(probe(simulate) == report, 'source changed during backup')
            for name, size in SNAPSHOT.items():
                require(digest(regular(dest / name, size)) == hashes[name], 'backup readback mismatch')
            manifest = dict(format=FORMAT, capture_id=secrets.token_hex(16), created_unix=int(time.time()),
                            storage=storage, source=report, files=hashes)
            encoded = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
            _write_new(folder, MANIFEST, encoded)
            os.fsync(folder)
            os.fsync(parent)
        finally:
            os.close(folder)
    finally:
        os.close(parent)
    result = verify_backup(dest, digest(encoded))
    # Simulation and RAM staging never qualify as durable current backups.
    result['current_backup'] = storage == 'usb' and report['mode'] == 'live'
    return result


def _validated(destination, manifest_sha256):
    dest = Path(destination)
    require(dest.is_dir() and not dest.is_symlink(), 'expected a backup directory')
    require({p.name for p in dest.iterdir()} == set(SNAPSHOT) | {MANIFEST}, 'unexpected backup inventory')
    encoded = regular(dest / MANIFEST, 65536, exact=False)
    require(digest(encoded) == manifest_sha256, 'manifest digest mismatch')
    manifest = json.loads(encoded)
    require(isinstance(manifest, dict) and set(manifest) ==
            {'format', 'created_unix', 'capture_id', 'storage', 'source', 'files'}
            and manifest['format'] == FORMAT and type(manifest['created_unix']) is int and
            isinstance(manifest['capture_id'], str) and re.fullmatch('[0-9a-f]{32}', manifest['capture_id']),
            'invalid backup manifest')
    data = {name: regular(dest / name, size) for name, size in SNAPSHOT.items()}
    require(manifest['files'] == {name: digest(blob) for name, blob in data.items()}, 'backup digest mismatch')
    report = manifest['source']
    expected = validate_snapshot(data)
    expected.update(model='OPD2513', disk_bytes=DISK_BYTES, boot_environment='uboot-ram',
                    boot_a_sha256=ANDROID_SHA256, metadata_sha256=digest(data['metadata.bin']),
                    gpt_sha256=digest(data['gpt-primary.img'] + data['gpt-backup.img']))
    require(isinstance(report, dict) and set(report) == set(expected) |
            {'mode', 'slot', 'boot_session', 'boot_gpt_sha256', 'boot_partitions'} and
            all(report[k] == value for k, value in expected.items()) and report['slot'] in ('b', None),
            'manifest and storage profile disagree')
    if report['mode'] == 'simulation':
        require(manifest['storage'] == 'simulation' and report['boot_session'] is None and
                report['boot_gpt_sha256'] is None and report['boot_partitions'] == [],
                'invalid simulation provenance')
    else:
        require(report['mode'] == 'live' and manifest['storage'] in ('usb', 'volatile-ram') and
                isinstance(report['boot_session'], str) and
                str(uuid.UUID(report['boot_session'])) == report['boot_session'] and
                isinstance(report['boot_gpt_sha256'], str) and
                re.fullmatch('[0-9a-f]{64}', report['boot_gpt_sha256']) and
                isinstance(report['boot_partitions'], list) and len(report['boot_partitions']) == 2,
                'invalid live provenance')
    return manifest


def verify_backup(destination, manifest_sha256):
    """An offline match is never evidence that a backup is current."""
    info = _validated(destination, manifest_sha256)
    report = info['source']
    return dict(verified=True, manifest_sha256=manifest_sha256, capture_id=info['capture_id'],
                mode=report['mode'], storage=info['storage'], installed_version=report['installed_version'],
                boot_b_sha256=report['boot_b_sha256'], backup_scope='boot_b',
                current_backup=False, data_backed_up=False, writes_enabled=False)


def restore_preflight(destination, manifest_sha256, simulate=None, *,
                      current_destination=None, current_manifest_sha256=None):
    """Check only a boot_b rollback. Never restore GPT or stale Data metadata."""
    source = _validated(destination, manifest_sha256)
    candidate = source['source']
    require(candidate['mode'] == ('live' if simulate is None else 'simulation'),
            'simulation and live backups must never be mixed')
    now = probe(simulate)
    require(now['slot'] == 'b' and now['boot_environment'] == 'uboot-ram',
            'restore preflight requires explicit Android B slot evidence in offline RAM')
    for key in ('mode', 'model', 'gpt_sha256', 'boot_gpt_sha256', 'boot_partitions',
                'data_seed_id', 'boot_a_sha256'):
        require(candidate[key] == now[key], f'wrong device or layout: {key}')
    changed = now['boot_b_sha256'] != candidate['boot_b_sha256']
    if changed:
        require(current_destination is not None and current_manifest_sha256 is not None,
                'a separate current boot backup and its digest are required before rollback')
        safety = _validated(current_destination, current_manifest_sha256)
        require(safety['source'] == now and safety['capture_id'] != source['capture_id'] and
                safety['storage'] in ('usb', 'simulation'), 'current backup is stale or volatile')
        require(probe(simulate) == now, 'source changed during preflight')
    return dict(mode=now['mode'], verified=True, scope='boot_b', writes_enabled=False,
                current_version=now['installed_version'], target_version=candidate['installed_version'],
                action='rollback-check-only' if changed else 'already-matches',
                data_metadata_changed=candidate['metadata_sha256'] != now['metadata_sha256'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    for command in ('create', 'verify', 'preflight'):
        sub = subs.add_parser(command)
        sub.add_argument('destination', type=Path)
        if command != 'verify':
            source_args(sub)
        if command != 'create':
            sub.add_argument('--manifest-sha256', required=True)
        if command == 'preflight':
            sub.add_argument('--current-destination', type=Path)
            sub.add_argument('--current-manifest-sha256')
    args = parser.parse_args()
    try:
        if args.command == 'create':
            result = create_backup(args.destination, args.simulate)
        elif args.command == 'verify':
            result = verify_backup(args.destination, args.manifest_sha256)
        else:
            result = restore_preflight(args.destination, args.manifest_sha256, args.simulate,
                                       current_destination=args.current_destination,
                                       current_manifest_sha256=args.current_manifest_sha256)
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, struct.error) as error:
        parser.error(str(error))
