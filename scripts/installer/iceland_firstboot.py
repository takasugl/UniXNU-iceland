# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Pure, offline OPD2513 first-install boot image assembly. No device access.

The caller supplies a newly built four-way loader and a freshly packaged
BootShim/UEFI/ESP. Only these two gzip streams go into a template. Neither a
donor boot partition nor an installed macOS volume is a packaging input.
The signer must separately establish clean input provenance and authenticate
the template digest. Structural checks cannot establish that files are public.

The caller must verify model, UFS geometry, ABL state, backup provenance and
separate authorization before *any* write. Never switch active slot. Android
uses the kernel in boot_a with the B-slot ramdisks, DT and bootconfig. Mirror
the target's own stock B to A if needed, verify A, then install B last.
For rollback restore stock B first, verify it, then restore the original A
if changed. This module never modifies AVB policy, vbmeta or slot flags.
"""
import hashlib
import struct
from typing import NamedTuple

import iceland_layout as layout
from iceland_layout import BLOCK, require
from iceland_probe import SEED_SHA256, _inflate, digest

M = 1 << 20
SHIM, UEFI, ESP = 288, 3 * M, 200 * M
STOCK_A_SHA256 = '617d3ff7ff8a23265b26d40a3b95b536fca918d9aee53a4922899f36688fe200'
STOCK_B_SHA256 = 'fa2e42d3aa470c39a24b72bc5d3848ce6356801cdf8b7fda78380f630ede8f30'
# NUL-separated uboot/loader.env lines, without the trailing NUL.
ENV_SHA256 = '9194c026e1327fbca32a1f0b53ebac11b5f98757aca62071924436ef2aa68df6'
FRAME = struct.Struct('<8sIII32s32s32s')
MAGIC = b'ICEFST01'


class FirstBoot(NamedTuple):
    boot_a: bytes
    boot_b: bytes
    report: dict


def _pin(text):
    require(isinstance(text, str) and len(text) == 64, 'invalid SHA-256')
    value = bytes.fromhex(text)
    require(len(value) == 32 and text == value.hex() and any(value), 'invalid SHA-256')
    return value


def _stock(image, expected, allowed):
    require(type(image) is bytes and len(image) == 96 * M and expected in allowed
            and digest(image) == expected, 'unqualified stock image or stale backup')
    size, = struct.unpack_from('<I', image, 8)
    header = struct.pack('<8s9I', b'ANDROID!', size, 0, 0, 1584, 0, 0, 0, 0, 4)
    require(image[:BLOCK] == header.ljust(BLOCK, b'\0')
            and 40 * M < BLOCK + size < 42 * M
            and image[BLOCK+56:BLOCK+60] == b'ARM\x64', 'wrong Android v4 kernel')
    # Check the physical location of the stock AVB records before reserving
    # the dual3 metadata window. The *whole-image pins* authenticate stock.
    magic, major, minor, original, offset, length = struct.unpack_from('>4sIIQQQ', image, -64)
    require((magic, major, minor) == (b'AVBf', 1, 0) and BLOCK + size <= original == offset
            and offset % BLOCK == 0 and 256 <= length <= 42 * M - offset,
            'stock AVB records outside the preserved gap')
    tag, _, _, auth, aux, algo = struct.unpack_from('>4sIIQQI', image, offset)
    require(tag == b'AVB0' and algo == 2 and 256 + auth + aux == length, 'wrong stock vbmeta')


def verify_kernel(kernel: bytes, seed: bytes) -> str:
    """Return the SHNGSEED2 identity after checking the linked kernel's references."""
    logical, regions = layout.packed.regions(seed)
    require(logical == layout.DATA_BYTES and regions and digest(seed) != SEED_SHA256,
            'fresh 283 GiB Data seed required')
    sid = layout.packed.seed_identity(logical, regions)
    require(sid != layout.SEED_ID and any(any(data) for _, data in regions),
            'old or empty Data seed')
    require(kernel.startswith(struct.pack('<II', 0xfeedfacf, 0x100000c))
            and kernel.count(bytes.fromhex(sid)) == 1 and bytes.fromhex(layout.SEED_ID) not in kernel
            and bytes.fromhex(layout.ROOT_DIGEST) in kernel
            and b'IcelandUfs: OPD2513 Data v1 resumed pages=' in kernel
            and b'NativeRamBlock: OPD2513 refused Data state=' in kernel,
            'kernel lacks the matching OPD2513 resume-only Data policy')
    return sid


def _long_name(parts, short):
    checksum = 0
    for byte in short:
        checksum = ((checksum >> 1) + ((checksum & 1) << 7) + byte) & 255
    data = bytearray()
    for number, rec in enumerate(reversed(parts), 1):
        require(rec[0] == number + (64 if number == len(parts) else 0)
                and rec[13] == checksum and rec[12] == 0 and rec[26:28] == b'\0\0',
                'bad FAT long-name chain')
        data += rec[1:11] + rec[14:26] + rec[28:32]
    return data.decode('utf-16le').split('\0')[0]


def _payload_files(esp, *, first=True):
    """Read the fixed mtools-produced ESP without mounting or accepting stale sectors."""
    cluster_size = 2048
    fat_start, fat_size = 32 * 512, 797 * 512
    start = fat_start + 2 * fat_size
    require(len(esp) == ESP and esp[71:90] == b'ICELANDESP FAT32   ' and esp[510:512] == b'\x55\xaa'
            and struct.unpack_from('<HBHB', esp, 11) == (512, 4, 32, 2)
            and struct.unpack_from('<IIII', esp, 32) == (ESP // 512, 797, 0, 2), 'wrong Iceland ESP')
    fat = esp[fat_start:fat_start + fat_size]
    require(fat == esp[fat_start + fat_size:start], 'FAT copies disagree')
    used = set()

    def read(first, size):
        count = (size + cluster_size - 1) // cluster_size
        pos = start + (first - 2) * cluster_size
        end = pos + count * cluster_size
        require(first >= 2 and size > 0 and end <= ESP and (first + count) * 4 <= len(fat),
                'file outside FAT image')
        for i in range(first, first + count):
            nxt = struct.unpack_from('<I', fat, 4 * i)[0]
            require(i not in used and nxt == (0x0fffffff if i == first + count - 1 else i + 1),
                    'cross-linked or fragmented FAT file')
            used.add(i)
        require(not any(esp[pos+size:end]), 'stale FAT file padding')
        return esp[pos:pos + size]

    def directory(cluster, expected):
        data = bytes(read(cluster, cluster_size))
        files, parts = {}, []
        for offset in range(0, cluster_size, 32):
            rec = data[offset:offset+32]
            if not rec[0]:
                require(not any(data[offset:]), 'stale FAT directory')
                break
            if rec[11] == 15:
                parts.append(rec)
                continue
            short = rec[:11]
            if short in (b'.          ', b'..         ', b'ICELANDESP '):
                require(not parts, 'unexpected FAT name')
                continue
            name = _long_name(parts, short) if parts else short.rstrip().decode('ascii')
            parts.clear()
            require(name in expected and name not in files and rec[11] == expected[name],
                    'unexpected file on the boot ESP')
            first = struct.unpack_from('<H', rec, 26)[0] | struct.unpack_from('<H', rec, 20)[0] << 16
            size, = struct.unpack_from('<I', rec, 28)
            if rec[11] == 16:
                require(not size, 'wrong directory size')
                files[name] = first
            else:
                files[name] = read(first, size)
        require(not parts and files.keys() == expected.keys(), 'missing FAT entry')
        return files

    efi = directory(2, {'EFI': 16})['EFI']
    uni = directory(efi, {'UniXNU': 16})['UniXNU']
    settings = directory(uni, {'Payloads': 16, 'unixnu.toml': 32})
    files = directory(settings['Payloads'], {n: 32 for n in (
        'scratch-data.img', 'kernel.macho', 'kernel.macho.adt',
        'kernel.macho.trustcache', 'kernel.macho.gpuaddon')})
    if first:
        import iceland_adt
        iceland_adt.require_template(bytes(files['kernel.macho.adt']))
        # U-Boot patches these two records only after verifying the entire
        # signed payload. Reject ambiguous locations elsewhere in the ESP.
        iceland_adt.require_unique(esp)
    # A new ESP contains only the above files/directories, contiguously
    # allocated from the first data cluster, with a clean free area.
    require(max(used) == len(used) + 1 and not any(esp[start + len(used) * cluster_size:]),
            'unaccounted FAT data')
    require(len(settings['unixnu.toml']) <= 65536, 'oversized boot configuration')
    return (bytes(settings['unixnu.toml']), bytes(files['kernel.macho']),
            bytes(files['scratch-data.img']))


def _check_config(data):
    import tomllib
    config = tomllib.loads(data.decode('utf-8'))
    entries = config.get('entry')
    require(config.get('boot') == {'default': 'xnu', 'timeout': 0}
            and isinstance(entries, list) and all(type(x) is dict for x in entries), 'bad boot config')
    xnu = [e for e in entries if e.get('id') == 'xnu' or e.get('type') == 'xnu']
    require(len(xnu) == 1 and xnu[0].get('id') == xnu[0].get('type') == 'xnu'
            and xnu[0].get('path') == 'Payloads/kernel.macho'
            and xnu[0].get('initrd') == 'Payloads/scratch-data.img'
            and isinstance(xnu[0].get('args'), str), 'wrong kernel or initrd path')
    opts = [x for x in xnu[0]['args'].split()
            if x.split('=', 1)[0] in ('data-persist', 'data-reset', 'data-volatile-mib')]
    require(opts == ['data-persist=2'], 'unsafe Data boot arguments')


def _streams(template):
    require(type(template) is bytes and len(template) >= FRAME.size, 'short template')
    magic, left, right, size, kit, kernel_sha, seed_sha = FRAME.unpack_from(template)
    require(magic == MAGIC and FRAME.size + left + right == len(template)
            and 0 < left < M - BLOCK and 39 * M < right < 92 * M
            and 0 < size <= 192 * (1 << 20) and not size % BLOCK and any(kit),
            'bad template geometry')
    loader = template[FRAME.size:FRAME.size + left]
    packed = template[FRAME.size + left:]
    binary, used = _inflate(loader, 8 << 20)
    require(used == left and binary[56:60] == b'ARM\x64', 'invalid U-Boot stream')
    start = binary.find(b'\0stdin=serial,button-kbd\0')
    marker = b'\0ice_first_kit_size='
    end = binary.find(marker)
    require(0 <= start < end and digest(binary[start+1:end]) == ENV_SHA256
            and binary.count(marker) == 1 and binary.startswith(marker + str(size).encode() + b'\0', end)
            and binary.count(b'\0bootcmd=') == 1
            and all(k in binary for k in (b'ICESEL02', b'ICEMNT02', b'ice_abl_slot', b'ICEADT01',
                                         kit, bytes.fromhex(STOCK_B_SHA256))),
            'wrong four-way loader, maintenance kit or origin')
    total = SHIM + UEFI + ESP
    raw, used = _inflate(packed, total)
    require(used == right and len(raw) == total and raw[56:60] == b'ARM\x64'
            and struct.unpack_from('<QQ', raw, 8) == (0xa7100000, total)
            and struct.unpack_from('<Q4s', raw, SHIM+32) == (UEFI, b'_FVH')
            and all(hashlib.sha256(x).digest() in binary for x in (packed, raw)),
            'wrong BootShim, UEFI or loader binding')
    config, kernel, seed = _payload_files(memoryview(raw)[SHIM + UEFI:])
    _check_config(config)
    require(hashlib.sha256(kernel).digest() == kernel_sha and hashlib.sha256(seed).digest() == seed_sha,
            'unexpected kernel or seed')
    sid = verify_kernel(kernel, seed)
    report = dict(template_sha256=digest(template), kernel_sha256=kernel_sha.hex(),
                  seed_sha256=seed_sha.hex(), seed_id=sid, kit_size=size, kit_sha256=kit.hex(),
                  origin_sha256=STOCK_B_SHA256, packed_sha256=digest(packed), raw_sha256=digest(raw))
    return loader, packed, seed, report


def export_template(loader_gzip: bytes, packed: bytes, *, seed_sha256: str, kernel_sha256: str,
                    kit_size: int, kit_sha256: str) -> bytes:
    """Package only the two clean streams. No Android headers, DTB, padding or partition dumps."""
    require(type(loader_gzip) is bytes and type(packed) is bytes and len(loader_gzip) < M
            and len(packed) < 92 * M and type(kit_size) is int and 0 < kit_size <= 192 * (1 << 20),
            'bad first-install inputs')
    template = (FRAME.pack(MAGIC, len(loader_gzip), len(packed), kit_size, _pin(kit_sha256),
                           _pin(kernel_sha256), _pin(seed_sha256)) + loader_gzip + packed)
    _streams(template)
    return template


def _checked(template, expected):
    require(type(template) is bytes and digest(template) == expected, 'template SHA-256 mismatch')
    return _streams(template)


def verify_template(template: bytes, *, template_sha256: str, kit_size: int, kit_sha256: str) -> dict:
    """The kit digest and length must come from the caller's independently verified Linux kit."""
    report = _checked(template, template_sha256)[3]
    require(type(kit_size) is int and report['kit_size'] == kit_size
            and report['kit_sha256'] == kit_sha256, 'maintenance kit mismatch')
    return report


def extract_seed(template: bytes, *, template_sha256: str) -> bytes:
    return _checked(template, template_sha256)[2]


def assemble(boot_b: bytes, loader: bytes, packed: bytes) -> bytes:
    """Deterministic layout shared by the builder and resident verifier. Inputs must be verified."""
    require(len(boot_b) == 96 * M and 0 < len(loader) < M - BLOCK
            and 39 * M < len(packed) < 92 * M, 'bad assembly geometry')
    prefix = bytearray(M)
    prefix[:BLOCK] = boot_b[:BLOCK]
    struct.pack_into('<I', prefix, 8, len(loader))
    prefix[BLOCK:BLOCK+len(loader)] = loader
    end = 3 * M + len(packed)
    image = b''.join((prefix, memoryview(packed)[:39*M], memoryview(boot_b)[40*M:42*M],
                      memoryview(packed)[39*M:], memoryview(boot_b)[end:]))
    require(len(image) == len(boot_b) and 42 * M < end < 95 * M, 'invalid assembled boot_b')
    return image


def build(boot_a: bytes, boot_b: bytes, template: bytes, *, boot_a_sha256: str, boot_b_sha256: str,
          template_sha256: str, slot: str, unlocked: bool, successful: bool) -> FirstBoot:
    """Assemble only this target's exact, verified stock profile, never a preinstalled layout."""
    require(slot == 'b' and unlocked is True and successful is True, 'require successful unlocked B slot')
    _stock(boot_a, boot_a_sha256, (STOCK_A_SHA256, STOCK_B_SHA256))
    _stock(boot_b, boot_b_sha256, (STOCK_B_SHA256,))
    loader, packed, _, report = _checked(template, template_sha256)
    image = assemble(boot_b, loader, packed)
    change_a = boot_a != boot_b
    report.update(original_boot_a_sha256=boot_a_sha256, original_boot_b_sha256=boot_b_sha256,
                  boot_a_sha256=boot_b_sha256, boot_b_sha256=digest(image),
                  write_boot_a=change_a, writes_enabled=False,
                  install_order=['boot_a', 'boot_b'] if change_a else ['boot_b'],
                  rollback_order=['boot_b', 'boot_a'] if change_a else ['boot_b'],
                  slot='b', stock_avb_valid_for_modified_boot_b=False)
    return FirstBoot(boot_b, image, report)


def verify_readback(plan: FirstBoot, boot_a: bytes, boot_b: bytes) -> None:
    """Compare complete readbacks with the offline result, including gap and tail."""
    for name, image, expected in (('boot_a', boot_a, plan.boot_a), ('boot_b', boot_b, plan.boot_b)):
        require(type(image) is bytes and len(image) == 96 * M and image == expected
                and digest(image) == plan.report[name + '_sha256'], name + ' readback mismatch')
