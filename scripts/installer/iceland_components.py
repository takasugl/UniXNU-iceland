# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline structural checks for the OPD2513 prebuilt component directory.

Supply reviewed bytes from independent build inputs, never from the directory
being checked. Keep the directory quiescent and package the reviewed bytes.
These checks cannot establish provenance, redistribution rights or authenticity.
The assembled kernel collection, ESP, Data, trust caches and firmware are local
installation products and are never inputs to this interface.
"""
import hashlib
import os
import re
import stat
import struct
import tomllib
from pathlib import Path

import iceland_adt
from iceland_firstboot import ESP, SHIM, UEFI, _check_config
from iceland_layout import require

HEADER = struct.Struct('<8I')
SEGMENT = struct.Struct('<II16s4Q4I')
SECTION = struct.Struct('<16s16sQQ8I')
MH_MAGIC_64, CPU_ARM64, MH_EXECUTE = 0xfeedfacf, 0x100000c, 2
LC_SEGMENT_64, LC_FILESET_ENTRY = 0x19, 0x80000035
# As in the Erhai 0.16 prebuilt gate, exclude compiler-rt profiling code.
# Plain bundle IDs such as com.apple.filesystems.apfs are also referenced by
# XNU itself. Look for packaged kexts and specific foreign runtime markers.
FORBIDDEN = (
    b'libclang_rt.cc_kext', b'LLVM_PROFILE_FILE', b'___llvm_profile_register_function',
    b'lprofGetHostName', b'.kext/Contents/MacOS/', b'<key>_PrelinkInfoDictionary</key>',
    b'com.apple.driver.AppleMobileFileIntegrity', b'com.apple.kext.CoreTrust',
    b'com.apple.driver.AppleFDEKeyStore', b'com.apple.security.AppleImage4',
    b'com.apple.driver.ApplePMGR', b'com.apple.iokit.IO80211Family',
)


def _kernel(data):
    require(HEADER.size <= len(data) < ESP, 'invalid kernel size')
    magic, cpu, _, kind, count, commands, _, reserved = HEADER.unpack_from(data)
    require((magic, cpu, kind, reserved) == (MH_MAGIC_64, CPU_ARM64, MH_EXECUTE, 0),
            'expected a standalone arm64 MH_EXECUTE kernel')
    pos, end = HEADER.size, HEADER.size + commands
    require(0 < count <= commands // 8 and end <= len(data), 'invalid Mach-O command table')
    spans, strings = [], []
    executable = False
    for _ in range(count):
        require(pos + 8 <= end, 'truncated Mach-O command')
        cmd, size = struct.unpack_from('<II', data, pos)
        require(size >= 8 and size % 8 == 0 and pos + size <= end, 'invalid Mach-O command size')
        require(cmd != LC_FILESET_ENTRY, 'kernel collection entry')
        if cmd == LC_SEGMENT_64:
            require(size >= SEGMENT.size, 'truncated Mach-O segment')
            _, _, raw, vm, vsize, offset, length, _, prot, n, _ = SEGMENT.unpack_from(data, pos)
            seg = raw.rstrip(b'\0')
            require(size == SEGMENT.size + n * SECTION.size and seg and b'\0' not in seg
                    and length <= vsize and offset + length <= len(data), 'invalid Mach-O segment')
            # The standalone XNU linker leaves **empty** prelink slots.
            require(not (seg.startswith((b'__PRELINK', b'__PLK_')) and (length or vsize)),
                    'prelinked kernel payload')
            if length:
                spans.append((offset, offset + length))
                executable |= bool(seg in (b'__TEXT', b'__TEXT_EXEC') and prot & 4)
            for at in range(pos + SEGMENT.size, pos + size, SECTION.size):
                name, owner, addr, used, start, _, _, _, flags, *_ = SECTION.unpack_from(data, at)
                name = name.rstrip(b'\0')
                require(name and b'\0' not in name and owner == raw, 'invalid section name or owner')
                if not used:
                    continue
                require(not name.startswith((b'__llvm_prf_', b'__firmware')),
                        'embedded firmware or profiling data')
                require(vm <= addr <= addr + used <= vm + vsize, 'section outside virtual mapping')
                if flags & 255 in (1, 12, 18):  # S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL
                    continue
                require(offset <= start <= start + used <= offset + length
                        and start - offset == addr - vm, 'section outside file mapping')
                if seg == b'__TEXT' and name == b'__cstring':
                    strings.append((start, start + used))
        pos += size
    require(pos == end and executable,
            'incomplete kernel command table or missing executable text')
    cursor = 0
    for start, stop in sorted(spans):
        require(start == cursor and stop >= end, 'unmapped or overlapping kernel bytes')
        cursor = stop
    require(cursor == len(data), 'extra bytes after kernel')
    require(data.find(struct.pack('<II', MH_MAGIC_64, CPU_ARM64), HEADER.size) < 0,
            'nested Mach-O in kernel')
    for marker in FORBIDDEN:
        require(marker not in data, 'foreign runtime or prelinked driver in kernel')
    # The RamBlock driver itself includes this C literal. A packed disk
    # instead has a little-endian version word directly after the magic.
    for match in re.finditer(b'DBRDISK1', data):
        require(data[match.end():match.end()+1] == b'\0'
                and any(lo <= match.start() and match.end() < hi for lo, hi in strings),
                'packed Data in kernel')


def _config(data):
    # Accept the generated menu (or just its xnu entry), without arbitrary
    # extra TOML values, comments, escaped blobs or unbounded boot arguments.
    require(len(data) <= 4096 and b'#' not in data and b'\\' not in data,
            'unexpected boot config content')
    try:
        _check_config(data)
        cfg = tomllib.loads(data.decode('utf-8'))
    except (ValueError, RecursionError):
        raise ValueError('invalid boot configuration') from None
    version, kits = cfg.get('version', 1), cfg.get('kits', {'autoload': False})
    require(cfg.keys() <= {'version', 'boot', 'kits', 'entry'} and type(version) is int
            and version == 1 and type(cfg['boot']['timeout']) is int
            and kits == {'autoload': False} and kits['autoload'] is False, 'unexpected boot options')
    seen = set()
    for entry in cfg['entry']:
        key = entry.get('id')
        title = entry.get('title', '')
        require(type(key) is str and key not in seen and type(title) is str
                and title.isprintable() and len(title) <= 64, 'bad menu entry')
        seen.add(key)
        if key == 'xnu':
            args = entry['args']
            require(entry.keys() <= {'id', 'type', 'title', 'args', 'path', 'initrd'}
                    and len(args) <= 2048 and re.fullmatch(r'[ -~]+', args)
                    and all(len(word) <= 96 for word in args.split()), 'unexpected kernel options')
        else:
            require(key in ('reset', 'shutdown', 'tools') and entry.get('type') == 'action'
                    and entry.get('action') == key and entry.keys() <= {'id', 'type', 'title', 'action'},
                    'unexpected boot action')


def _shim(data):
    # Iceland BootShim.S, no diagnostic bars. ADR x1,_Payload (+288), B _Start
    # (+60), FD base, complete image size, zero flags/reserved, then ARM64 magic.
    header = struct.pack('<IIQQ32x4s4x', 0x10000901, 0x1400000f, 0xa7100000,
                         SHIM + UEFI + ESP, b'ARMd')
    tail = struct.pack('<4I', 0xd61f00a0, 0x14000000, 0xd503201f, 0xd503201f)
    require(len(data) == SHIM and data.startswith(header) and data.endswith(tail)
            and all(struct.unpack_from('<52I', data, len(header))), 'invalid Iceland BootShim')


def validate(name: str, data: bytes) -> None:
    """Check one component, with the exact release filename."""
    checks = {'kernel.macho': _kernel, 'kernel.macho.adt': iceland_adt.require_template,
              'unixnu.toml': _config, 'BootShim': _shim}
    require(type(name) is str and name in checks and type(data) is bytes and data,
            'unsupported or empty release component')
    # Build paths can occur in __cstring and in debug records, even when
    # the executable itself was built only from redistributable sources.
    require(not any(marker in data for marker in (
        b'/Users/', b'/home/', b'\\Users\\', b'/private/var/folders/', b'/.ssh/',
        b'-----BEGIN ', b'github_' b'pat_', b'gh' b'p_', b'Authorization: Bearer ')),
        'private build path or credential marker')
    checks[name](data)
    if name == 'kernel.macho.adt':
        require(hashlib.sha256(data).hexdigest() in iceland_adt.PUBLIC_SHA256,
                'not a reviewed public ADT')


def validate_release(folder: Path, expected: dict[str, bytes]) -> None:
    """Require exactly the reviewed subset, with no links or extra entries."""
    require(isinstance(folder, Path) and type(expected) is dict and expected,
            'missing reviewed components')
    for name, data in expected.items():
        validate(name, data)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        directory = os.open(folder, flags | os.O_DIRECTORY)
        try:
            require(set(os.listdir(directory)) == expected.keys(), 'wrong component set')
            for name, data in expected.items():
                before = os.stat(name, dir_fd=directory, follow_symlinks=False)
                require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                        and before.st_size == len(data), 'linked, irregular or wrong-sized component')
                with os.fdopen(os.open(name, flags, dir_fd=directory), 'rb') as stream:
                    current = os.fstat(stream.fileno())
                    require(os.path.samestat(before, current) and current.st_nlink == 1
                            and stream.read(len(data) + 1) == data, 'component bytes differ')
            require(set(os.listdir(directory)) == expected.keys(), 'component set changed')
        finally:
            os.close(directory)
    except OSError as exc:
        raise ValueError('cannot inspect release components') from exc
