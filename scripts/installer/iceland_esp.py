# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the fixed OPD2513 FAT32 RAM disk and BootShim stream in memory.

Use build_esp() first when building a UEFI bound to the disk length and CRC.
The caller supplies the corresponding firmware and is responsible for its
provenance and for validating the final signed template or update.
"""
import gzip
import io
import struct

import iceland_firstboot as fb
from iceland_layout import require

SECTOR, CLUSTER, RESERVED, FAT_SECTORS = 512, 2048, 32, 797
DATA = (RESERVED + 2 * FAT_SECTORS) * SECTOR
CLUSTERS = (fb.ESP - DATA) // CLUSTER
LABEL = b'ICELANDESP '
DATE = (2026 - 1980) << 9 | 1 << 5 | 1  # 2026-01-01 00:00:00, independent of host TZ
END = 0x0fffffff
# The root, EFI, UniXNU and Payloads directories occupy clusters 2 through 5.
# Keep file allocation independent of input order and host filesystem naming.
FILES = {
    'unixnu.toml': b'UNIXNU~1TOM',
    'kernel.macho': b'KERNEL~1MAC',
    'kernel.macho.adt': b'KERNEL~1ADT',
    'kernel.macho.gpuaddon': b'KERNEL~1GPU',
    'kernel.macho.trustcache': b'KERNEL~1TRU',
    'scratch-data.img': b'SCRATC~1IMG',
}


def _reserved(used):
    sectors = bytearray(RESERVED * SECTOR)
    struct.pack_into('<3s8sHBHBHHBHHHII', sectors, 0, b'\xeb\x58\x90', b'MSWIN4.1',
                     SECTOR, CLUSTER // SECTOR, RESERVED, 2, 0, 0, 0xf8, 0, 63, 255, 0,
                     fb.ESP // SECTOR)
    # FAT size, mirror flags, version, root cluster, FSInfo and boot backup.
    struct.pack_into('<IHHIHH', sectors, 36, FAT_SECTORS, 0, 0, 2, 1, 6)
    struct.pack_into('<BxBI11s8s', sectors, 64, 0x80, 0x29, 0x49434531, LABEL, b'FAT32   ')
    sectors[510:512] = b'\x55\xaa'
    struct.pack_into('<I', sectors, SECTOR, 0x41615252)
    struct.pack_into('<III', sectors, SECTOR + 484, 0x61417272, CLUSTERS - used,
                     2 + used if used < CLUSTERS else 0xffffffff)
    struct.pack_into('<I', sectors, SECTOR + 508, 0xaa550000)
    sectors[3*SECTOR-2:3*SECTOR] = b'\x55\xaa'
    sectors[6*SECTOR:9*SECTOR] = sectors[:3*SECTOR]
    return sectors


def _entry(short, attr, cluster, size=0, name=''):
    """A short FAT entry preceded by its reverse-ordered VFAT name records."""
    require(len(short) == 11, 'invalid FAT alias')
    record = struct.pack('<11sB2xHHHHHHHI', short, attr, 0, DATE, DATE, cluster >> 16,
                         0, DATE, cluster & 0xffff, size)
    if not name:
        return record
    checksum = 0
    for b in short:
        checksum = ((checksum >> 1) + ((checksum & 1) << 7) + b) & 255
    utf = name.encode('utf-16le')
    for pos in range(0, len(utf), 26):
        seq = pos // 26 + 1
        piece = utf[pos:pos + 26]
        if pos + 26 >= len(utf):
            seq |= 0x40
            if len(piece) < 26:
                piece = (piece + b'\0\0').ljust(26, b'\xff')
        record = struct.pack('<B10sBxB12s2x4s', seq, piece[:10], 15, checksum,
                             piece[10:22], piece[22:]) + record
    return record


def _dots(cluster, parent):
    return _entry(b'.          ', 16, cluster) + _entry(b'..         ', 16, parent)


def build_esp(files: dict[str, bytes], *, first=True) -> bytes:
    """Build a 200 MiB superfloppy. first=False selects the fixed legacy Data seed."""
    require(type(first) is bool and type(files) is dict, 'expected Iceland files and a boolean boot profile')
    files = files.copy()
    _counts(files)
    config, kernel, seed = files['unixnu.toml'], files['kernel.macho'], files['scratch-data.img']
    require(len(config) <= 65536, 'oversized boot configuration')
    fb._check_config(config)
    if first:
        import iceland_adt
        iceland_adt.require_template(files['kernel.macho.adt'])
        fb.verify_kernel(kernel, seed)
    else:
        import iceland_origin
        iceland_origin.validate_legacy_files(kernel, seed)

    result = _layout(files)
    require(fb._payload_files(memoryview(result), first=first) == (config, kernel, seed),
            'Iceland ESP readback failed')
    return result


def _counts(files):
    require(type(files) is dict and files.keys() == FILES.keys()
            and all(type(data) is bytes and data for data in files.values()),
            'expected exactly six nonempty Iceland boot files')
    counts = {name: (len(files[name]) + CLUSTER - 1) // CLUSTER for name in FILES}
    require(4 + sum(counts.values()) <= CLUSTERS and (CLUSTERS + 2) * 4 <= FAT_SECTORS * SECTOR,
            'Iceland ESP capacity exceeded')
    return counts


def _layout(files):
    """Pure FAT layout only. Each caller must verify its profile before and after."""
    counts = _counts(files)
    used = 4 + sum(counts.values())
    fat = bytearray(FAT_SECTORS * SECTOR)
    struct.pack_into('<6I', fat, 0, 0x0ffffff8, END, END, END, END, END)
    directories = {
        2: _entry(LABEL, 8, 0) + _entry(b'EFI        ', 16, 3),
        3: _dots(3, 0) + _entry(b'UNIXNU     ', 16, 4, name='UniXNU'),
        4: _dots(4, 3) + _entry(b'PAYLOADS   ', 16, 5, name='Payloads'),
        5: _dots(5, 4),
    }
    cluster = 6
    for name, short in FILES.items():
        directory = 4 if name == 'unixnu.toml' else 5
        directories[directory] += _entry(short, 32, cluster, len(files[name]), name)
        last = cluster + counts[name] - 1
        for i in range(cluster, last):
            struct.pack_into('<I', fat, i * 4, i + 1)
        struct.pack_into('<I', fat, last * 4, END)
        cluster = last + 1

    # Seeking over padding and the unused area leaves zeroes. BytesIO avoids
    # building a second full-size image while converting a bytearray to bytes.
    image = io.BytesIO()
    image.write(_reserved(used))
    image.write(fat)
    image.write(fat)
    for entries in directories.values():
        require(len(entries) < CLUSTER, 'Iceland directory overflow')
        image.write(entries.ljust(CLUSTER, b'\0'))
    for name in FILES:
        image.write(files[name])
        image.seek(-len(files[name]) % CLUSTER, io.SEEK_CUR)
    require(image.tell() == DATA + used * CLUSTER, 'wrong Iceland FAT allocation')
    image.seek(fb.ESP - 1)
    image.write(b'\0')
    return image.getvalue()


def pack(shim: bytes, uefi: bytes, files: dict[str, bytes], *, first=True) -> bytes:
    """Return one gzip member without a file name, host OS, timestamp or trailing DTB."""
    total = fb.SHIM + fb.UEFI + fb.ESP
    require(type(shim) is bytes and len(shim) == fb.SHIM and shim[56:60] == b'ARM\x64'
            and struct.unpack_from('<QQ', shim, 8) == (0xa7100000, total), 'wrong Iceland BootShim')
    require(type(uefi) is bytes and len(uefi) == fb.UEFI
            and struct.unpack_from('<Q4s', uefi, 32) == (fb.UEFI, b'_FVH'), 'wrong Iceland UEFI')
    disk = build_esp(files, first=first)
    output = io.BytesIO()
    # GzipFile always writes OS=255. gzip.compress(mtime=0) can leak the
    # platform byte returned by the host zlib in Python 3.11 and 3.12.
    with gzip.GzipFile(filename='', fileobj=output, mode='wb', compresslevel=9, mtime=0) as stream:
        stream.write(shim)
        stream.write(uefi)
        stream.write(disk)
    return output.getvalue()
