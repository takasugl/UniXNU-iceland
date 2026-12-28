# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Private host-only OPD2513 diagnostic FAT rehearsals.

Pass independent trusted build pins, including the local prelink audit and
the *input* configuration and zero-identity ADT. Keep the original board's
memory profile. A private template is not a public distribution template.
The gzip member contains only FAT bytes, never firmware or an Android image.
No boot authorization, installation, signing, persistent trust or device I/O.
The separate volatile profile accepts only the complete reviewed relink
report. Its RAM changes cannot be recovered or paired with frozen firmware.
"""
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
from typing import NamedTuple
import zlib

import iceland_adt as adt
import iceland_esp as fat
import iceland_firstboot as first
from iceland_layout import require

_UBOOT = str(Path(__file__).resolve().parent/'uboot')
sys.path.insert(0, _UBOOT)
try:
    import rehearse_frozen_boot as frozen
    import rehearse_ram_log as ram
    import trial_timeout_audit as timer_audit
finally:
    sys.path.remove(_UBOOT)

LAYOUT = 'iceland-frozen-v1'
VOLATILE_LAYOUT = 'iceland-volatile-v1'
TITLE = b'title = "OPD2513 Frozen APFS - Offline Diagnostic Only"'
VOLATILE_TITLE = b'title = "OPD2513 Volatile APFS - Offline RAM Trial Only"'
MARKER = b'OPD2513 volatile APFS trial'
PROVIDERS = ('iceland_trial_transfer', 'iceland_trial_barrier', 'iceland_trial_ready')
HARDWARE = ('opd_ufs_unixnu_gpt_check', 'opd_ufs_unixnu_init', 'opd_ufs_unixnu_read')
OBJECTS = ('trial/kern_exec.o', 'trial/bsd_init.o', 'trial/IOKitBSDInit.cpo', 'trial/vfs_syscalls.o',
           'StorageAudit.a')
_ASYNC = ('__ZN14NativeRamBlock16doAsyncReadWriteEP18IOMemoryDescriptoryy'
          'P19IOStorageAttributesP19IOStorageCompletion')
CALLERS = {
    PROVIDERS[0]: [_ASYNC, _ASYNC],
    PROVIDERS[1]: [_ASYNC, '__ZN14NativeRamBlock18doSynchronizeCacheEv'],
    PROVIDERS[2]: ['__ZN14NativeRamBlock21reportWriteProtectionEPb'],
}
_OFFLINE = {'boot_authorized', 'device_install_allowed', 'device_tested',
            'runtime_qualified', 'entire_image_read_only_verified'}
OLD_TITLE = b'title = "UniXNU macOS (OPD2513)"'
LIMIT = 68 << 20
CONFIG, KERNEL, SEED = 'unixnu.toml', 'kernel.macho', 'scratch-data.img'


class Pins(NamedTuple):
    files: dict
    audit_sha256: str
    scope: frozen.signed.Scope


class Proof(NamedTuple):
    mapping: bytes
    signed: frozen.Proof
    audit: bytes


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require_frozen(kernel):
    require(MARKER not in kernel and b'_iceland_trial_' not in kernel,
            'volatile kernel is ineligible for the frozen profile')


def _audit(data, kernel, seed):
    require_frozen(kernel)
    require(type(data) is dict and data.get('mode') == 'trial'
            and data.get('sha256') == digest(kernel) and data.get('fileset_bytes') == len(kernel)
            and data.get('keep_packed_sha256') == digest(seed)
            and data.get('kext_prelinked') is True and data.get('controls_reproduced') is True
            and all(data.get(k) is False for k in ('device_install_allowed', 'boot_authorized',
                'runtime_qualified', 'device_tested', 'entire_image_read_only_verified', 'rawdump_writer_present'))
            and all(type(data.get(k)) is int and data[k] == n for k, n in (
                ('members', 79), ('closure', 86), ('unresolved', 0), ('stubbed', 0),
                ('ram_routes_checked', 8), ('denials_checked', 4), ('frozen_measurements_checked', 2))),
            'not the audited RAM diagnostic fileset')
    require(kernel.startswith(bytes.fromhex('cffaedfe0c000001020000c00c000000'))
            and b'OPD2513LOG01' not in kernel and b'_opd_ufs_flush\0' not in kernel
            and all(kernel.count(b'_'+name+b'\0') == 1 for name in
                    (b'ice_diag_ram', b'iceland_import_frozen_seed', b'iceland_reject_frozen_write',
                     b'iceland_verified_apfs_role')), 'unexpected kernel capabilities')


def _volatile_report(raw, kernel, seed, native, native_sha256):
    """Consume the full, independently pinned native and prelink comparison.

    This binds the machine-code audit to both local readbacks. Counts and
    symbol names alone do not establish control flow or a safe boot.
    """
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), 'duplicate audit field')
        return result

    def record(row, names, offline=False):
        fields = set(names) | (_OFFLINE if offline else set())
        require(type(row) is dict and row.keys() == fields and
                (not offline or all(row[k] is False for k in _OFFLINE)), 'wrong volatile audit fields')
        return row

    def exact(row, **fields):
        require(all(type(row.get(k)) is type(value) and row[k] == value for k, value in fields.items()),
                'inconsistent volatile audit')

    def part(mode):
        pair = record(data[mode], ('native', 'prelink'))
        shared = {'mode', 'unresolved', 'storage_audit', 'sha256', 'kext_prelinked'}
        unit = record(pair['native'], shared | {'bytes', 'full_kernel_linked', 'input_sha256',
                      'link_warnings', 'warning_sha256', 'diagnostic_sha256', 'keep_packed_sha256'}, True)
        kc = record(pair['prelink'], shared | {'fileset_bytes', 'members', 'closure', 'stubbed', 'input'}, True)
        exact(unit, mode=mode, full_kernel_linked=True, unresolved=0, link_warnings=24, kext_prelinked=False,
              keep_packed_sha256=digest(seed))
        exact(kc, mode=mode, kext_prelinked=True, members=79, closure=86, unresolved=0, stubbed=0)
        source = record(kc['input'], ('entry', 'kernelcache_sha256', 'native_sha256'))
        exact(source, native_sha256=unit['sha256'], entry='com.apple.kernel')
        objects = record(unit['input_sha256'], OBJECTS)
        for pin in (*objects.values(), unit['sha256'], unit['warning_sha256'], unit['diagnostic_sha256'],
                    kc['sha256'], source['kernelcache_sha256']):
            first._pin(pin)
        require(type(unit['bytes']) is int and type(kc['fileset_bytes']) is int and
                0 < unit['bytes'] <= 32 << 20 and unit['bytes'] < kc['fileset_bytes'] < first.ESP,
                'invalid volatile audit sizes')
        for item in (unit, kc):
            check = record(item['storage_audit'], {'denials_checked', 'ram_routes_checked',
                'frozen_measurements_checked', 'entire_image_read_only_verified', 'rawdump_writer_present',
                'storage_archive_hardware', 'scsi_gate_sha256', 'volatile_providers'} |
                ({'volatile_callers'} if mode == 'trial' else set()))
            exact(check, denials_checked=4, ram_routes_checked=8, frozen_measurements_checked=2,
                  entire_image_read_only_verified=False, rawdump_writer_present=False,
                  volatile_providers=list(PROVIDERS) if mode == 'trial' else [], storage_archive_hardware=list(HARDWARE))
            first._pin(check['scsi_gate_sha256'])
            if mode == 'trial':
                exact(check, volatile_callers=CALLERS)
        require(unit['storage_audit'] == kc['storage_audit'], 'storage audit changed at prelink')
        return unit, kc

    data = record(json.loads(raw, object_pairs_hook=unique),
                  ('control', 'trial', 'rc16_native_reproduced', 'rc16_fileset_reproduced'), True)
    exact(data, rc16_native_reproduced=True, rc16_fileset_reproduced=True)
    old, previous = part('control')
    new, current = part('trial')
    require(type(native) is bytes and type(native_sha256) is str and digest(native) == native_sha256,
            'wrong independent native pin')
    exact(new, sha256=native_sha256, bytes=len(native), diagnostic_sha256=old['diagnostic_sha256'],
          warning_sha256=old['warning_sha256'])
    exact(current, sha256=digest(kernel), fileset_bytes=len(kernel))
    require(new['sha256'] != old['sha256'] and current['sha256'] != previous['sha256'] and
            new['input_sha256']['StorageAudit.a'] != old['input_sha256']['StorageAudit.a'] and
            new['storage_audit']['scsi_gate_sha256'] == old['storage_audit']['scsi_gate_sha256'] and
            current['input']['kernelcache_sha256'] == previous['input']['kernelcache_sha256'],
            'unexpected control or storage lineage')


def _volatile_readback(native, kernel, proof, *, mount_timeout=False):
    arm = ram.ARM64E[:12]
    require(native.startswith(arm + struct.pack('<I', 2)) and len(kernel) >= 32 and
            kernel.startswith(arm + struct.pack('<I', 12)), 'expected arm64e native and fileset')
    count, length = struct.unpack_from('<II', kernel, 16)
    pos, end = 32, 32+length
    require(79 <= count <= 4096 and end <= len(kernel), 'invalid fileset bounds')
    members = {}
    for _ in range(count):
        require(pos+8 <= end, 'truncated fileset')
        cmd, size = struct.unpack_from('<II', kernel, pos)
        require(size >= 8 and not size % 8 and pos+size <= end, 'invalid fileset command')
        if cmd == 0x80000035:
            require(size >= 32, 'short fileset entry')
            offset, start = struct.unpack_from('<QI', kernel, pos+16)
            require(32 <= start < size and end <= offset <= len(kernel)-32, 'invalid member offset')
            name, sep, _ = kernel[pos+start:pos+size].partition(b'\0')
            kind = 2 if name == b'com.apple.kernel' else 11
            require(sep and name and name not in members and
                    kernel[offset:offset+16] == arm + struct.pack('<I', kind), 'unexpected fileset member')
            members[name] = offset
        pos += size
    require(pos == end and len(members) == len(set(members.values())) == 79 and b'com.apple.kernel' in members,
            'wrong fileset membership')
    required = PROVIDERS + HARDWARE + ram.SITES + ram.DENIED + (
        'ice_diag_ram', 'iceland_import_frozen_seed', 'iceland_reject_frozen_write', 'iceland_verified_apfs_role')
    timer = ('iceland_trial_mount_begin', 'iceland_trial_mount_done') if mount_timeout else ()
    messages = (b'iceland-mount-timeout', b'[Iceland] Owner mounts complete, deadline cancelled',
                b'[Iceland] Still waiting for root media')
    for blob in (native, kernel):
        require(blob.count(MARKER) == 1 and blob.count(b'_iceland_trial_') == len(PROVIDERS + timer)
                and all(blob.count(msg) == int(mount_timeout) for msg in messages)
                and b'OPD2513LOG01' not in blob
                and all(blob.count(b'_'+s.encode()+b'\0') == 1 for s in required + timer)
                and all(b'_'+s.encode()+b'\0' not in blob for s in ram.REMOVED + ('iceland_create_ufs_window',)),
                'unexpected volatile kernel capabilities')
    frozen.check_pins(native, proof.mapping, proof.signed)
    for payload in (proof.mapping, proof.signed.index):
        require(native.count(hashlib.sha384(payload).digest()) == 1, 'ambiguous native measurement')


def _config(source):
    first._check_config(source)
    require(len(source) <= 65536 and source.count(OLD_TITLE) == 1 and TITLE not in source and VOLATILE_TITLE not in source
            and source.count(b'boot-payload-release=1') == 1, 'unexpected source boot config')
    config = source.replace(OLD_TITLE, TITLE)
    import tomllib
    doc = tomllib.loads(config.decode())
    entry = doc['entry'][0]
    args = entry['args'].split() if entry.get('id') == 'xnu' else []
    require(len(config) <= 65536 and doc.get('version') == 1 and doc.get('kits') == {'autoload': False}
            and entry.get('title') == TITLE.split(b'"')[1].decode()
            and [e.get('id') for e in doc['entry']] == ['xnu', 'reset', 'shutdown', 'tools']
            and all(e.get('type') == 'action' and e.get('action') == e['id'] for e in doc['entry'][1:])
            and 'boot-payload-release=1' in args and 'apfs-boot-shim=1' in args
            and not any(a.partition('=')[0] in ('rd', 'rootdev', 'boot-uuid', 'data-format') for a in args)
            and len({s.partition('=')[0] for s in args}) == len(args), 'ambiguous diagnostic boot config')
    first._check_config(config)
    return config


def _components(files, proof, pins):
    fat._counts(files)
    require(type(pins) is Pins and type(pins.files) is dict and pins.files.keys() == files.keys()
            and all(digest(value) == pins.files[name] for name, value in files.items())
            and type(proof) is Proof and type(proof.audit) is bytes and 0 < len(proof.audit) <= 65536
            and digest(proof.audit) == pins.audit_sha256, 'component or audit digest mismatch')
    require(type(proof.mapping) is bytes and type(proof.signed) is frozen.Proof
            and type(pins.scope) is frozen.signed.Scope and proof.signed.scope == pins.scope
            and pins.scope.minimum_xid == proof.signed.xid, 'unexpected signing scope or checkpoint')


def _transport(files, proof):
    kernel, seed = files[KERNEL], files[SEED]
    require(seed == frozen.packed(proof.mapping, proof.signed), 'not the authenticated KeepPacked transport')
    frozen.check_pins(kernel, proof.mapping, proof.signed)
    for payload in (proof.mapping, proof.signed.index):
        require(kernel.count(hashlib.sha384(payload).digest()) == 1, 'ambiguous frozen measurement')
    tree = files['kernel.macho.adt']
    adt.require_template(tree)
    require(tree.count(struct.pack('<32sI16x', b'PackedRAMDisk', 16)) == 1
            and b'RAMDisk'.ljust(32, b'\0') not in tree, 'expected only PackedRAMDisk')


def _verify(files, proof, pins):
    _components(files, proof, pins)
    _audit(json.loads(proof.audit), files[KERNEL], files[SEED])
    _transport(files, proof)
    return files | {CONFIG: _config(files[CONFIG])}


def _readback(disk, files):
    require(first._payload_files(memoryview(disk)) == (files[CONFIG], files[KERNEL], files[SEED]),
            'wrong frozen FAT contents')
    # The existing independent parser checks both allocation tables, padding,
    # names and all chains. Also compare all six files at their directory LBAs.
    for name, alias in fat.FILES.items():
        directory = 4 if name == CONFIG else 5
        offset = fat.DATA + (directory-2)*fat.CLUSTER
        rows = [disk[i:i+32] for i in range(offset, offset+fat.CLUSTER, 32) if disk[i:i+11] == alias]
        require(len(rows) == 1 and rows[0][11] == 32, 'ambiguous FAT file')
        row = rows[0]
        lo, n = struct.unpack_from('<HI', row, 26)
        cluster = lo | (struct.unpack_from('<H', row, 20)[0] << 16)
        start = fat.DATA + (cluster-2)*fat.CLUSTER
        require(cluster >= 6 and n == len(files[name]) and memoryview(disk)[start:start+n] == files[name],
                'FAT file readback mismatch')


def _unpack(packed, expected):
    require(0 < len(packed) <= LIMIT and packed.startswith(bytes.fromhex('1f8b08000000000002ff')),
            'invalid host gzip or capacity exceeded')
    stream = zlib.decompressobj(31)
    restored = stream.decompress(packed, len(expected)+1)
    require(stream.eof and not stream.unused_data and not stream.unconsumed_tail and restored == expected,
            'host gzip readback mismatch')


def assemble(files, proof, pins):
    """Return (raw FAT, single-member FAT gzip, report). No firmware is emitted."""
    require(type(files) is dict, 'expected six independently pinned board inputs')
    files = _verify(files.copy(), proof, pins)
    return _generate(files, proof, pins, LAYOUT)


def _volatile_config(source, *, screen_log=False):
    """Select verified owner mounts. Only explicit RAM diagnostics use the video console."""
    import tomllib
    legacy, owner = b'apfs-boot-shim=1', b'apfs-boot-shim=0'
    config = _config(source).replace(TITLE, VOLATILE_TITLE)
    require(config.count(legacy) == 1 and owner not in config, 'ambiguous APFS boot selector')
    require(type(screen_log) is bool, 'invalid screen log selection')
    selector = owner + (b' vc-text=1' if screen_log else b'')
    trial = config.replace(legacy, selector, 1)
    before, after = (tomllib.loads(b.decode())['entry'][0]['args'] for b in (config, trial))
    # native_owner_cache_prepare rejects a nonzero shim or dyld_flags bit 3.
    # Do not allow a second selector or a dyld override in this trial.
    require(after == before.replace(legacy.decode(), selector.decode(), 1)
            and len(after.encode()) < 1024 and all(32 <= ord(c) <= 126 for c in after)
            and not any(arg.partition('=')[0] == 'vc-text' for arg in before.split())
            and [arg for arg in after.split() if arg.partition('=')[0] in
                 ('apfs-boot-shim', 'dyld_flags')] == [owner.decode()],
            'incompatible verified Preboot arguments')
    return trial


def assemble_volatile(files, proof, pins, *, native, native_sha256, screen_log=False, mount_timeout=False):
    """Offline FAT only. Supply the complete comparison and an independent native pin."""
    require(type(files) is dict, 'expected six independently pinned board inputs')
    require(type(mount_timeout) is bool and (not mount_timeout or screen_log is True),
            'timed RAM trial requires explicit screen diagnostics')
    files = files.copy()
    _components(files, proof, pins)
    _volatile_report(proof.audit, files[KERNEL], files[SEED], native, native_sha256)
    # A repinned report cannot reclassify the separate rawdump writer as RAM-only.
    for blob in (native, files[KERNEL]):
        require(not any(name in blob for name in
                        (b'_ice_log_command\0', b'_ice_log_save_locked\0', b'_ice_log_event\0')),
                'diagnostic writer in RAM-only profile')
    _transport(files, proof)
    _volatile_readback(native, files[KERNEL], proof, mount_timeout=mount_timeout)
    if mount_timeout:
        require(timer_audit.verify(native, files[KERNEL]) == {
            'mount_timeout_seconds': 900, 'executables_checked': 2},
            'incomplete RAM timer wiring audit')
    files[CONFIG] = _volatile_config(files[CONFIG], screen_log=screen_log)
    require(files[CONFIG].count(VOLATILE_TITLE) == 1 and TITLE not in files[CONFIG] and
            len(files[CONFIG]) <= 65536, 'ambiguous volatile config')
    first._check_config(files[CONFIG])
    disk, packed, report = _generate(files, proof, pins, VOLATILE_LAYOUT)
    if mount_timeout:
        report['mount_timeout_seconds'] = 900
    return disk, packed, dict(report, native_sha256=native_sha256, volatile_overlay=True, persistent_writes=False)


def _generate(files, proof, pins, layout):
    disk = fat._layout(files)
    _readback(disk, files)
    output = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=output, compresslevel=9, mtime=0) as stream:
        stream.write(disk)
    packed = output.getvalue()
    _unpack(packed, disk)
    scope = pins.scope
    free = fat.CLUSTERS - 4 - sum(fat._counts(files).values())
    require(struct.unpack_from('<I', disk, 1000)[0] == free, 'unexpected ESP free count')
    return disk, packed, dict(layout=layout, logical_bytes=299 << 30, esp_bytes=len(disk),
        esp_sha256=digest(disk), esp_crc32=zlib.crc32(disk), esp_free_bytes=free*fat.CLUSTER,
        gzip_bytes=len(packed), gzip_sha256=digest(packed), gzip_content='fat-only',
        kernel_sha256=digest(files[KERNEL]), seed_sha256=digest(files[SEED]),
        files={n: digest(b) for n, b in files.items()}, audit_sha256=pins.audit_sha256,
        map_sha384=hashlib.sha384(proof.mapping).hexdigest(),
        index_sha384=hashlib.sha384(proof.signed.index).hexdigest(),
        generation=scope.generation, container=str(scope.container), xid=proof.signed.xid,
        frozen_read_only=layout == LAYOUT, firmware_paired=False, boot_authorized=False,
        device_install_allowed=False, device_tested=False, runtime_qualified=False)
