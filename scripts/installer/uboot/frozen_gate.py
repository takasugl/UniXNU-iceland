# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only, offline OPD2513 pairing. No firmware builder or loader installation.

Use only with a separately audited and verified frozen store and its private
ESP. Obtain all four SHA-256 pins and the five EDK II defines independently
from trusted build records. A matching pair does not authorize a launch.
The index authenticates entire aligned chunks, including absent zero chunks.
The primary XNU read verifier must still check every subsequent access.
"""
import hashlib
from pathlib import Path
import struct
import zlib

import rehearse_frozen_boot as boot
import iceland_firstboot as fb
import iceland_volume_esp as frozen

fs = boot.fs
store = fs.store
require = boot.require
HERE = Path(__file__).resolve().parent


def spans():
    """Fixed physical offsets, never offsets from the image under test."""
    prefix = (store.PAYLOAD_OFFSET // store.PAGE + 31) // 32
    start = store.PAYLOAD_OFFSET // store.PAGE
    extra = [start + 256, start + 262400, fs.BLOCKS-1]
    pages = [n*32 for n in range(prefix)] + [p//32*32 for p in extra]
    return [(p, min(32, fs.BLOCKS-p)) for p in pages]


def _samples(fd, proof):
    scope = proof.scope
    wanted = {block//32 for block, _ in spans()}
    table = {at: pin for at, pin in fs.ENTRY.iter_unpack(memoryview(proof.index)[fs.HEADER.size:])
             if at in wanted}
    data = []
    for block, size in spans():
        chunk = store._read(fd, block*4096, size*4096)
        pin = table.get(block//32)
        require((pin == hashlib.sha384(chunk).digest() if pin else not any(chunk)),
                'changed boot metadata chunk')
        data.append(chunk)
    header = data[0][:4096]
    present, = struct.unpack_from('<Q', header, 80)
    require(5 <= present <= store.PAGES and header == store.store_header(store.PAGES, present),
            'wrong store geometry')
    for slot, page, count in ((-3, 2393+256, 262144), (-2, fs.BASE, 78380800-262400)):
        start = page%32 * 4096
        nx = data[slot][start:start+4096]
        require(struct.unpack_from('<4sIQ', nx, 32) == (b'NXSB', 4096, count), 'bad container')
    require(nx[72:88] == scope.container.bytes and int.from_bytes(nx[16:24], 'little') == proof.xid,
            'wrong container or APFS generation')
    return data


def defines(raw, proof, esp, esp_pin, kernel_pin):
    """EDK II defines for a verified frozen diagnostic ESP, never a legacy seed."""
    require(type(esp) is bytes and len(esp) == fb.ESP and type(esp_pin) is str and fb.digest(esp) == esp_pin,
            'wrong independent ESP pin')
    # first=True checks both /chosen properties, their zero values and their
    # uniqueness in the entire FAT image before we locate either value.
    config, kernel, seed = fb._payload_files(memoryview(esp), first=True)
    frozen.require_frozen(kernel)
    require(config.count(frozen.TITLE) == 1 and frozen.VOLATILE_TITLE not in config and
            frozen._config(config.replace(frozen.TITLE, frozen.OLD_TITLE, 1)) == config,
            'wrong frozen diagnostic config')
    require(type(kernel_pin) is str and fb.digest(kernel) == kernel_pin and seed == boot.packed(raw, proof),
            'kernel or frozen seed mismatch')
    boot.check_pins(kernel, raw, proof)
    require(proof.scope.minimum_xid == proof.xid and
            all(kernel.count(hashlib.sha384(data).digest()) == 1 for data in (raw, proof.index)),
            'unexpected frozen checkpoint or ambiguous kernel measurements')

    def offset(name):
        return str(esp.index(name.ljust(32, b'\0')) + 36)

    return {
        'ICELAND_SHIM_BOOT_BYTES': str(len(esp)),
        'ICELAND_SHIM_BOOT_CRC32': f'{zlib.crc32(esp):#010x}',
        'ICELAND_FIRST_ADT': 'TRUE',
        'ICELAND_FIRST_CHIP_OFFSET': offset(b'unique-chip-id'),
        'ICELAND_FIRST_SEED_OFFSET': offset(b'random-seed'),
    }


def measure(path, raw, proof, esp, esp_pin, kernel_pin, *, expected_flags=None):
    """Derive the loader's SHA-256 checks from two signed SHA-384 tables."""
    flags = defines(raw, proof, esp, esp_pin, kernel_pin)
    if expected_flags is not None:
        require(type(expected_flags) is dict and expected_flags == flags, 'wrong frozen firmware defines')
    with store._source(path, store.STORE_BYTES) as (fd, _):
        samples = _samples(fd, proof)
    return [hashlib.sha256(data).digest() for data in samples], samples


def _layout(image, esp):
    total = fb.SHIM + fb.UEFI + fb.ESP
    require(len(image) == total and image[56:60] == b'ARM\x64'
            and struct.unpack_from('<QQ', image, 8) == (0xa7100000, total)
            and struct.unpack_from('<Q4s', image, fb.SHIM+32) == (fb.UEFI, b'_FVH')
            and memoryview(image)[fb.SHIM+fb.UEFI:] == esp, 'wrong frozen BootShim, UEFI or embedded ESP')


def verify_pair(path, raw, proof, esp, esp_pin, kernel_pin, packed, packed_pin, raw_pin, expected_flags):
    """Return measure()'s read-only samples only for the exact matched pair.

    raw is the signed map. packed_pin covers the single BootShim gzip member,
    raw_pin covers the expanded BootShim + FD + ESP. expected_flags is the
    five-field subset recorded by the trusted FD build, not a firmware parser.
    """
    require(type(expected_flags) is dict and type(esp) is bytes and len(esp) == fb.ESP,
            'expected independent firmware defines and complete ESP')
    require(type(packed) is bytes and 39 << 20 < len(packed) < frozen.LIMIT
            and packed.startswith(bytes.fromhex('1f8b08000000000002ff'))
            and type(packed_pin) is str and fb.digest(packed) == packed_pin,
            'bad frozen BootShim gzip or compressed pin')
    image, used = fb._inflate(packed, fb.SHIM + fb.UEFI + fb.ESP)
    require(used == len(packed) and type(raw_pin) is str and fb.digest(image) == raw_pin,
            'trailing gzip bytes or wrong expanded pin')
    _layout(image, esp)
    return measure(path, raw, proof, esp, esp_pin, kernel_pin, expected_flags=expected_flags)


def constants(pins):
    require(len(pins) == 78 and all(type(p) is bytes and len(p) == 32 and any(p) for p in pins),
            'invalid check table')
    rows = ['{' + ','.join(map(str, p)) + '}' for p in pins]
    return 'static const unsigned char ice_pair_sha[78][32] = {\n' + ',\n'.join(rows) + '\n};\n'


def diagnostic():
    """Transform only the disposable check command. Never add a boot path."""
    src = (HERE/'iceland_chain.inc').read_text()
    helper = (HERE/'IcelandFrozenGate.h').read_text().replace('#pragma once\n', '')
    marker = 'static int iceland_chain('
    src = boot.once(src, marker, helper + '\n' + marker)
    src = boot.once(src, '\tulong fdt = get_prev_bl_fdt_addr();\n', '')
    start = src.index('\tif (!dry && memcmp(src, "SHNGROOT"')
    end = src.index('#ifdef ICE_FIRST_ADT', start)
    src = src[:start] + '''\tif (!dry || !ice_pair_probe(dev, part.start, part.size, src, n * CHAIN_PAGE))
\t\tgoto failed;
''' + src[end:]
    start = src.index('\tif (dry) return CMD_RET_SUCCESS;')
    src = src[:start] + '\treturn CMD_RET_SUCCESS;\n' + src[src.index('failed:', start):]
    src = boot.once(src, '"Start verified BootShim from boot_b"', '"Check frozen OPD2513 pairing only"')
    require(src.count('ice_pair_probe(') == 2 and 'memcpy(' not in helper and
            not any(t in src for t in ('armv8_switch_to_el2', 'cleanup_before_linux', 'blk_dwrite', 'SHNGROOT')),
            'unexpected transfer or legacy path')
    return src
