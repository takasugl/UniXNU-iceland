# SPDX-License-Identifier: GPL-2.0-or-later
"""Private OPD2513 RAM trial using a signed unified-store checkpoint.

Use independent local inputs for the owner ADT, native and prelink comparison,
FAT, EDK II defines, BootShim gzip and its expanded bytes. The two signatures
authenticate the maps, not an entire boot image. An unlocked ABL must load a
separately authenticated trial image. Never install the image or put a donor
tree, a device identifier or generated C constants in source control.
"""
import gzip
import hashlib
import io
from pathlib import Path
import struct
import zlib

import frozen_gate as gate

volume, fb, require = gate.frozen, gate.fb, gate.require
HERE = Path(__file__).resolve().parent


def verify(*, files, proof, pins, native, native_pin, esp, esp_pin, donor, donor_pin,
           screen_log=False, mount_timeout=False):
    """Return five FD defines and one private ADT page for this RAM boot."""
    require(type(esp) is bytes and len(esp) == fb.ESP and type(esp_pin) is str and
            fb.digest(esp) == esp_pin, 'wrong independent trial FAT pin')
    require(type(donor) is bytes and type(donor_pin) is str and fb.digest(donor) == donor_pin
            and type(files) is dict and volume.adt.template(donor) == files.get('kernel.macho.adt'),
            'wrong owner device tree')
    offsets = volume.adt._offsets(donor)
    chip, seed = offsets[b'unique-chip-id'], offsets[b'random-seed']
    uid, nonce = donor[chip:chip+8], donor[seed:seed+256]
    require(any(uid) and any(nonce), 'missing owner identity')
    data = (b'ICEADT01'+uid+nonce).ljust(4096-32, b'\0')
    page = data + hashlib.sha256(data).digest()

    # Rebuild all six components, including the actual audit and both signed
    # envelopes. A title, fileset marker or an offline report alone is insufficient.
    rebuilt, _, report = volume.assemble_volatile(files, proof, pins, native=native,
                                                  native_sha256=native_pin, screen_log=screen_log,
                                                  mount_timeout=mount_timeout)
    require(rebuilt == esp and report['layout'] == volume.VOLATILE_LAYOUT and
            report['volatile_overlay'] is True and report['persistent_writes'] is False,
            'unmatched volatile trial FAT')
    fb._payload_files(memoryview(esp), first=True)
    return dict(ICELAND_SHIM_BOOT_BYTES=str(len(esp)), ICELAND_SHIM_BOOT_CRC32=f'{zlib.crc32(esp):#010x}',
                ICELAND_FIRST_ADT='TRUE', ICELAND_FIRST_CHIP_OFFSET=str(esp.index(b'unique-chip-id'.ljust(32,b'\0'))+36),
                ICELAND_FIRST_SEED_OFFSET=str(esp.index(b'random-seed'.ljust(32,b'\0'))+36)), page


def pair(path, *, packed, packed_pin, raw_pin, flags, **inputs):
    """Require an independently audited regular store, never a device node."""
    require(type(packed) is bytes and 0 < len(packed) < volume.LIMIT
            and packed.startswith(bytes.fromhex('1f8b08000000000002ff'))
            and type(packed_pin) is str and fb.digest(packed) == packed_pin, 'wrong trial gzip')
    raw, used = fb._inflate(packed, fb.SHIM + fb.UEFI + fb.ESP)
    require(used == len(packed) and type(raw_pin) is str and fb.digest(raw) == raw_pin,
            'changed or trailing trial bytes')
    gate._layout(raw, inputs['esp'])
    del raw
    expected, identity = verify(**inputs)
    require(type(flags) is dict and flags == expected, 'unmatched trial firmware')
    with gate.store._source(path, gate.store.STORE_BYTES) as (fd, _):
        samples = gate._samples(fd, inputs['proof'].signed)
    return [hashlib.sha256(chunk).digest() for chunk in samples], samples, identity


# No shell or rescue route after rejection. A long power press exits the trial.
ENV = """stdin=serial
stdout=serial,vidconsole
stderr=serial,vidconsole
bootdelay=-2
bootcmd=ice_volatile
"""

# Mounted only in a disposable OPD2513 U-Boot copy. TEST UNIT READY,
# INQUIRY, READ CAPACITY(10/16) and READ(10/16). Check the service action
# of 0x9e and the DMA direction separately at the transport boundary.
OPCODES = """
static int ice_read(unsigned char command)
{
    return command == 0 || command == 0x12 || command == 0x25 ||
           command == 0x28 || command == 0x88 || command == 0x9e;
}
"""


def readonly_transport(src):
    """Reject write, unmap and vendor commands even outside our block reader."""
    require(fb.digest(src.encode()) == '6993c646c8c5f3164371d804689a2d5ad2c4b130f0e576b912c98838cf03b876',
            'unreviewed UFS transport')
    once = gate.boot.once
    marker = 'static int ufs_scsi_exec('
    src = once(src, marker, OPCODES + '\n' + marker)
    marker = '\tufshcd_prepare_req_desc_hdr(hba, &upiu_flags, pccb->dma_dir);'
    src = once(src, marker, '''\tif (!ice_read(pccb->cmd[0]) ||
\t    (pccb->cmd[0] == 0x9e && pccb->cmd[1] != 0x10) ||
\t    (pccb->dma_dir != DMA_FROM_DEVICE && pccb->dma_dir != DMA_NONE)) {
\t\treturn -EROFS;
\t}
''' + marker)
    # fDeviceInit is the self-clearing UFS initialization handshake. Do not
    # program attributes (including reference clock) or persistent descriptors.
    for op in ('DESC', 'ATTR'):
        start = src.index('\tcase UPIU_QUERY_OPCODE_WRITE_'+op+':')
        end = src.index('\tcase UPIU_QUERY_OPCODE_READ_'+op+':', start)
        src = src[:start] + src[end:]
    marker = '\tcase UPIU_QUERY_OPCODE_TOGGLE_FLAG:'
    return once(src, marker, marker+'''
        if (opcode != UPIU_QUERY_OPCODE_SET_FLAG || idn != QUERY_FLAG_IDN_FDEVICEINIT)
            return -EROFS;''')


def readonly_scsi(src):
    """Remove SCSI write and erase operations from this isolated build."""
    require(fb.digest(src.encode()) == '192dfb811ffd32b864509f022aedf7826c1f3db110958944cdbb8bef8b0a2181',
            'unreviewed SCSI transport')
    for first, next_func in (('static void scsi_setup_write_ext(', 'static ulong scsi_read('),
                             ('static ulong scsi_write(', 'static void scsi_ident_cpy(')):
        src = src[:src.index(first)] + src[src.index(next_func):]
    return gate.boot.once(src, '\t.write\t= scsi_write,\n\t.erase  = scsi_erase,\n', '')


def body():
    """Emit one RAM-only command. Reuse only the immutable parsers and probes."""
    common = (HERE/'maint.inc').read_text()
    layout = common[common.index('#define ICE_SHIM'):common.index('struct ice_image')]
    parsers = common[common.index('static int ice_zero'):common.index('#ifdef ICE_FIRST_ADT')]
    fields = common[common.index('static int ice_adt_fields'):common.index('/* Both callers')]
    probe = (HERE/'IcelandFrozenGate.h').read_text().replace('#pragma once\n', '')
    code = layout+parsers+fields+probe+r'''
static int ice_owner(const void *dt)
{
    static const char model[] = "Qualcomm Technologies, Inc. Canoe MTP,iceland-O";
    static const char key[] = "oplusboot.serialno=";
    const char *p, *end, *slot = env_get("abl_slot_arg"), *unlock = env_get("abl_unlock_arg");
    const char *mode = env_get("abl_boot_mode");
    int len, chosen, found = 0;

    if (!dt || dt == gd->fdt_blob || !slot || strcmp(slot, "ice.abl_slot=b") ||
        !unlock || strcmp(unlock, "ice.abl_unlocked=1") || !mode || !strcmp(mode, "charger"))
        return 0;
    p = fdt_getprop(dt, 0, "model", &len);
    if (!p || len != sizeof(model) || memcmp(p, model, sizeof(model)))
        return 0;
    chosen = fdt_path_offset(dt, "/chosen");
    if (chosen < 0) return 0;
    p = fdt_getprop(dt, chosen, "bootargs", &len);
    if (!p || len < 2 || len > SZ_64K || p[len-1] || memchr(p, 0, len-1))
        return 0;
    end = p + len - 1;
    while (p < end) {
        const char *begin;
        while (p < end && (*p == ' ' || *p == '\t')) p++;
        begin = p;
        while (p < end && *p != ' ' && *p != '\t') p++;
        if (p-begin >= (int)sizeof(key)-1 && !memcmp(begin, key, sizeof(key)-1)) {
            if (found || p-begin != sizeof(key)-1+8 ||
                !ice_sha((const u8 *)begin + sizeof(key)-1, 8, serial_sha))
                return 0;
            found = 1;
        }
    }
    return found;
}

static int ice_volatile(struct cmd_tbl *cmdtp, int flag, int argc, char *const argv[])
{
    struct blk_desc *dev;
    struct disk_partition part;
    const u8 *page = ice_package + ICELAND_PACKED;
    u8 *scratch = (u8 *)ICELAND_SRC, *dst = (u8 *)ICELAND_DST;
    ulong fdt = get_prev_bl_fdt_addr(), size = ICELAND_PACKED;

    if (argc != 1 || !size || size >= 68 * SZ_1M ||
        !iceland_buffer_ok(ICELAND_SRC, 32 * CHAIN_PAGE) ||
        !iceland_buffer_ok(ICELAND_DST, ICE_RAW + 1) ||
        !iceland_buffer_ok(0xa7100000UL, ICE_FV) ||
        !iceland_buffer_ok(0xab800000UL, ICE_ESP) ||
        !ice_owner((const void *)fdt) ||
        !ice_sha(ice_package, size, packed_sha) ||
        !ice_sha(page, CHAIN_PAGE, identity_sha) || !ice_page(page, "ICEADT01", 272) ||
        ice_zero(page+8, 8) || ice_zero(page+16, 256))
        goto failed;
    if (scsi_scan(false) || chain_find_part("scsi", "unixnu", &dev, &part) ||
        !dev || dev->lun != 0 || dev->lba != 124444672ULL ||
        !ice_pair_probe(dev, part.start, part.size, scratch, 32 * CHAIN_PAGE))
        goto failed;
    if (gunzip(dst, ICE_RAW + 1, (u8 *)ice_package, &size) ||
        !ice_payload_layout(dst, size) || !ice_sha(dst, size, raw_sha) ||
        !ice_adt_fields(dst + ICE_SHIM + ICE_FV, ICE_ESP, page, false) ||
        !ice_pair_probe(dev, part.start, part.size, scratch, 32 * CHAIN_PAGE))
        goto failed;
    cleanup_before_linux();
    armv8_switch_to_el2(fdt, 0, 0, 0, ICELAND_DST, ES_TO_AARCH64);
failed:
    puts("OPD2513 RAM trial stopped. Check device, slot and signed store.\n");
    hang();
    return CMD_RET_FAILURE;
}
U_BOOT_CMD(ice_volatile, 1, 0, ice_volatile, "Verified OPD2513 RAM trial", "");
'''
    require(code.count('ice_pair_probe(') == 3 and code.count('armv8_switch_to_el2(') == 1 and
            not any(t in code for t in ('blk_dwrite', 'ICE_TAIL', 'SHNGROOT', 'ice_first_adt', 'run_command')),
            'unexpected write or fallback in volatile profile')
    return code


def sources(path, *, serial_pin, **arguments):
    """Return a private .inc file and a matching .incbin payload after verification.

    Supply the SHA-256 of the eight-byte oplusboot.serialno value from this
    board's trusted ABL evidence. The payload contains private owner data.
    Only compile in disposable storage outside the source repository.
    """
    pins, samples, identity = pair(path, **arguments)
    packed = arguments['packed']
    header = (HERE/'iceland_chain.inc').read_text().split('static int iceland_menu(')[0]
    header = gate.boot.once(header, '#include "iceland_image.h"', '#include <scsi.h>\n#include <hang.h>')
    header += '#ifdef CONFIG_BLOCK_CACHE\n#error OPD2513 RAM trial requires uncached reads\n#endif\n'
    header += gate.constants(pins)
    header += f'#define ICELAND_PACKED {len(packed)}UL\n'
    for key, value in (('serial', serial_pin), ('packed', arguments['packed_pin']),
                       ('raw', arguments['raw_pin']), ('identity', fb.digest(identity))):
        initializer = ','.join(map(str, fb._pin(value)))
        header += f'static const u8 {key}_sha[] = {{{initializer}}};\n'
    header += r'''
extern const u8 ice_package[ICELAND_PACKED + CHAIN_PAGE];
__asm__(".pushsection .rodata.ice_package,\"a\",%progbits\n"
        ".balign 16\n"
        "ice_package:\n"
        ".incbin \"ice-package.bin\"\n"
        ".popsection\n");
'''
    return header+body(), packed+identity, samples


def _header(size):
    return struct.pack('<8s9I', b'ANDROID!', size, 0, 0, 1584, 0, 0, 0, 0, 4).ljust(4096, b'\0')


def readback(image, loader_pin):
    """Strict v4 GKI with no ramdisk, command line, signature or data after padding."""
    require(type(image) is bytes and 4096 < len(image) <= 80 << 20, 'wrong v4 trial size')
    size, = struct.unpack_from('<I', image, 8)
    end = 4096+size
    require(size and image[:4096] == _header(size) and len(image) == end+(-size % 4096)
            and not any(image[end:]), 'unexpected Android header, length or padding')
    raw, used = fb._inflate(image[4096:end], 72 << 20)
    require(used == size and type(loader_pin) is str and fb.digest(raw) == loader_pin and
            raw[56:60] == b'ARM\x64', 'different trial loader or trailing gzip data')
    offset, required = struct.unpack_from('<QQ', raw, 8)
    require(offset == 0 and len(raw) <= required <= 80 << 20 and
            raw.count(b'\0'.join(ENV.encode().splitlines())+b'\0') == 1 and
            raw.count(b'bootcmd=') == raw.count(b'bootdelay=') == 1 and
            b'ice.abl_slot=b\0' in raw and b'ice.abl_unlocked=1\0' in raw and
            not any(t in raw for t in (b'iceland_chain', b'ice_next', b'ice_rescue', b'qcom_android_chain')),
            'wrong ARM64 trial loader profile')
    return raw


def android(loader, loader_pin, package):
    """Wrap a separately reviewed U-Boot binary containing sources()'s private payload."""
    require(type(loader) is bytes and len(loader) <= 72 << 20 and type(package) is bytes and
            4096 < len(package) <= volume.LIMIT+4096 and loader.count(package) == 1,
            'missing or duplicated private RAM payload')
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, compresslevel=9, mtime=0) as out:
        out.write(loader)
    packed = buf.getvalue()
    image = _header(len(packed))+packed+bytes(-len(packed) % 4096)
    require(readback(image, loader_pin) == loader, 'wrong v4 trial round trip')
    return image
