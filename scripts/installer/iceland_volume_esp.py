# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Private host-only OPD2513 frozen diagnostic FAT rehearsal.

Pass independent trusted build pins, including the local prelink audit and
the *input* configuration and zero-identity ADT. Keep the original board's
memory profile. A private template is not a public distribution template.
The gzip member contains only FAT bytes, never firmware or an Android image.
No boot authorization, installation, signing, persistent trust or device I/O.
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
finally:
    sys.path.remove(_UBOOT)

LAYOUT = 'iceland-frozen-v1'
TITLE = b'title = "OPD2513 Frozen APFS - Offline Diagnostic Only"'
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


def _audit(data, kernel, seed):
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


def _config(source):
    first._check_config(source)
    require(len(source) <= 65536 and source.count(OLD_TITLE) == 1 and TITLE not in source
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


def _verify(files, proof, pins):
    fat._counts(files)
    require(type(pins) is Pins and type(pins.files) is dict and pins.files.keys() == files.keys()
            and all(digest(value) == pins.files[name] for name, value in files.items())
            and type(proof) is Proof and type(proof.audit) is bytes and 0 < len(proof.audit) <= 65536
            and digest(proof.audit) == pins.audit_sha256, 'component or audit digest mismatch')
    require(type(proof.mapping) is bytes and type(proof.signed) is frozen.Proof
            and type(pins.scope) is frozen.signed.Scope and proof.signed.scope == pins.scope
            and pins.scope.minimum_xid == proof.signed.xid, 'unexpected signing scope or checkpoint')
    kernel, seed = files[KERNEL], files[SEED]
    _audit(json.loads(proof.audit), kernel, seed)
    require(seed == frozen.packed(proof.mapping, proof.signed), 'not the authenticated KeepPacked transport')
    frozen.check_pins(kernel, proof.mapping, proof.signed)
    for payload in (proof.mapping, proof.signed.index):
        require(kernel.count(hashlib.sha384(payload).digest()) == 1, 'ambiguous frozen measurement')
    tree = files['kernel.macho.adt']
    adt.require_template(tree)
    require(tree.count(struct.pack('<32sI16x', b'PackedRAMDisk', 16)) == 1
            and b'RAMDisk'.ljust(32, b'\0') not in tree, 'expected only PackedRAMDisk')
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
    return disk, packed, dict(layout=LAYOUT, logical_bytes=299 << 30, esp_bytes=len(disk),
        esp_sha256=digest(disk), esp_crc32=zlib.crc32(disk), esp_free_bytes=free*fat.CLUSTER,
        gzip_bytes=len(packed), gzip_sha256=digest(packed), gzip_content='fat-only',
        kernel_sha256=digest(files[KERNEL]), seed_sha256=digest(files[SEED]),
        files={n: digest(b) for n, b in files.items()}, audit_sha256=pins.audit_sha256,
        map_sha384=hashlib.sha384(proof.mapping).hexdigest(),
        index_sha384=hashlib.sha384(proof.signed.index).hexdigest(),
        generation=scope.generation, container=str(scope.container), xid=proof.signed.xid,
        frozen_read_only=True, firmware_paired=False, boot_authorized=False,
        device_install_allowed=False, device_tested=False, runtime_qualified=False)
