#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only inventory of the installed OPD2513 dual boot profile.

--live uses Linux sysfs and block devices. --simulate DIR consumes *only*
regular files, with no fallback to hardware. The simulation inputs are
device.json (model, disk_bytes, slot, boot_environment), boot_a.img and the
five files named in SNAPSHOT. No probes of the user payload or unixnu tail.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import uuid
import zlib

import iceland_layout as layout
from iceland_layout import BLOCK, GPT, require
from dual_sys.gpt import read_gpt

MIB = 1 << 20
BOOT_BYTES = 96 * MIB
DISK_BYTES = layout.DISK_BLOCKS * BLOCK
SNAPSHOT = {
    'boot_b.img': BOOT_BYTES,
    'gpt-primary.img': 6 * BLOCK,
    'gpt-backup.img': 5 * BLOCK,
    'root-header.bin': BLOCK,
    'metadata.bin': layout.METADATA_BLOCKS * BLOCK,
}
# Whole partition digests. A new maintenance release must qualify its exact
# boot_b (including the Android metadata gap and tail) before adding it here.
ANDROID_SHA256 = 'fa2e42d3aa470c39a24b72bc5d3848ce6356801cdf8b7fda78380f630ede8f30'
KNOWN_IMAGES = {
    '25e51c78397965c1c726fb4d44b2fa779e0947ec02a4328d1019086a4944baaf': 'plus25-data',
    'ddcde3de91bbd82fbd44c6b5e592d433d2cdf2ad4ea272abb31999def3fd32a3': 'plus30-secondary',
    '651ce04e53e5c641a0e6c6c8364e786b1a68bafa1752a9f5c61df452a9220526': 'plus32-gmem',
    'cba5e2253754d514b3ebc07738862c7fc6782a8bd3dfd9c7459223445fd300dc': 'plus32-gmem-picker',
    '92323ad665f6e7b924a5e090298477af9fe4285449c1200cf17ed3e75c8953d5': 'plus33',
}
SEED_BYTES = 20533440
SEED_SHA256 = '2337cfec0fe6ca0c98daa2f077065ca454f81b7f9e088652c1adc233f94bc6cb'
LUN0_NAMES = ('ssd persist misc keystore frp vbmeta_system_a vbmeta_system_b '
              'vbmeta_vendor_a vbmeta_vendor_b metadata rawdump splash_odm '
              'hybridswap super userdata unixnu').split()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular(path, size, *, exact=True):
    """Reject symlinks, devices, FIFOs and a path replaced during opening."""
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), f'expected a regular file: {path.name}')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and os.path.samestat(before, info),
                'regular input changed while opening')
        require(0 < info.st_size <= size and (not exact or info.st_size == size),
                f'bad length: {path.name}')
        data = os.pread(fd, info.st_size, 0)
        after = os.fstat(fd)
        require(len(data) == info.st_size == after.st_size and info.st_mtime_ns == after.st_mtime_ns,
                f'input changed: {path.name}')
        return data
    finally:
        os.close(fd)


def _inflate(data, limit):
    try:
        stream = zlib.decompressobj(31)
        raw = stream.decompress(data, limit + 1)
    except zlib.error as error:
        raise ValueError('bad boot gzip stream') from error
    require(stream.eof and len(raw) <= limit, 'truncated or oversized boot gzip stream')
    return raw, len(data) - len(stream.unused_data)


def inspect_boot(image):
    """Check the installed menu and recover the packed seed from its paired payload."""
    sha = digest(image)
    require(len(image) == BOOT_BYTES and sha in KNOWN_IMAGES, 'unrecognized 96 MiB boot_b')
    size, ramdisk = struct.unpack_from('<II', image, 8)
    require(image[:8] == b'ANDROID!' and struct.unpack_from('<I', image, 40)[0] == 4 and
            not ramdisk and 0 < size < MIB - BLOCK, 'expected Android v4 U-Boot container')
    loader, used = _inflate(image[BLOCK:BLOCK + size], 8 * MIB)
    require(used == size and all(key in loader for key in (
        b'OPD2513_ICELAND_1222', b'opd_menu_default=macos', b'iceland_menu', b'iceland_chain',
        b'qcom_android_chain scsi boot_a', b'qcom_reboot_mode bootloader')),
        'incomplete dual-boot menu')
    # U-Boot skips the [40,42) MiB Android metadata window. Its hashes bind
    # both the compressed stream and the decoded BootShim + UEFI + FAT image.
    packed = image[MIB:40 * MIB] + image[42 * MIB:95 * MIB]
    raw, used = _inflate(packed, 256 * MIB)
    require(39 * MIB < used < len(packed) and raw[56:60] == b'ARM\x64' and
            struct.unpack_from('<QQ', raw, 8) == (0xa7100000, len(raw)) and
            hashlib.sha256(memoryview(packed)[:used]).digest() in loader and
            hashlib.sha256(raw).digest() in loader, 'unpaired BootShim payload')
    # Qualified images use a contiguous, uniquely identifiable scratch-data.img.
    marker = struct.pack('<8sIIQ', b'DBRDISK1', 1, BLOCK, layout.DATA_BYTES)
    offset = raw.find(marker)
    require(offset >= 0 and raw.find(marker, offset + 1) == -1, 'missing or ambiguous packed seed')
    seed = raw[offset:offset + SEED_BYTES]
    require(digest(seed) == SEED_SHA256, 'wrong embedded Data seed')
    return KNOWN_IMAGES[sha], seed


def _disk(primary, backup):
    gpt = GPT(primary, backup, BLOCK, layout.DISK_BLOCKS)
    require(gpt.h['count'] == 32 and [p['name'] for p in gpt.entries] == LUN0_NAMES and
            [p['index'] for p in gpt.entries] == list(range(1, 17)),
            'expected existing OPD2513 LUN0 layout')
    # This is a hint only. The Linux rescue cmdline may have lost the ABL slot.
    for pair in ('vbmeta_system', 'vbmeta_vendor'):
        flags = [bool(layout.partition(gpt, pair + suffix)['flags'] & (1 << 50))
                 for suffix in ('_a', '_b')]
        require(flags == [False, True], 'GPT A/B hints do not match B profile')
    return gpt


def _reject_unified(page, *, metadata=False):
    """A damaged system-store header must never fall through to stock or legacy.

    Legacy SHNGDATA is valid only at the old overlay offset, with no extension.
    Do not require either CRC to match for this *negative* identification.
    Even if both magic strings were damaged, the 299 GiB count and flags=5
    identify the unified layout. No bitmap or payload read is necessary.
    """
    if ((not metadata and page[:8] == b'SHNGDATA') or page[64:72] == b'SHNGEXT1' or
            (page[16:24] == struct.pack('<Q', (299 << 30) // BLOCK) and page[72:76] == struct.pack('<I', 5))):
        raise ValueError('检测到统一系统盘或受损的统一盘卷头。旧版向导已停止，请使用支持统一系统盘的新版向导。')


def _legacy_root(page):
    _reject_unified(page)
    layout.check_root(page)
    return page


def validate_snapshot(files):
    """Recheck backup contents without consulting the host or any block device."""
    require(set(files) == set(SNAPSHOT) and all(len(files[k]) == n for k, n in SNAPSHOT.items()),
            'incomplete snapshot')
    _reject_unified(files['root-header.bin'])
    _reject_unified(files['metadata.bin'], metadata=True)
    gpt = _disk(files['gpt-primary.img'], files['gpt-backup.img'])
    version, seed = inspect_boot(files['boot_b.img'])
    metadata = files['metadata.bin']
    plan = layout.preview(gpt, files['root-header.bin'], seed=seed, metadata=metadata)
    require(plan['mode'] == 'inspect', 'a fresh install is unsupported')
    return dict(installed_version=version, layout=plan, partitions=gpt.entries,
                data_generation=struct.unpack_from('<I', metadata, 56)[0],
                data_seed_id=layout.SEED_ID, boot_b_sha256=digest(files['boot_b.img']),
                gpt_slot_hint='b', tail_reserved=True, data_payload_verified=False,
                root_payload_verified=False, writes_enabled=False)


def _slot(*sources):
    """Only explicit ABL information counts. Neither the boot_b name nor
    the maintenance slot determines which Android slot actually booted."""
    slots = set()
    for text in sources:
        pattern = r'(?:^|\s)(androidboot\.slot(?:_suffix)?|ice\.abl_slot)[ \t]*=[ \t]*(\S*)'
        for key, token in re.findall(pattern, text):
            if key == 'ice.abl_slot' and token == 'unknown':
                slots.add(None)
                continue
            require(re.fullmatch(r'(?:_?[ab]|"_?[ab]")', token), 'invalid reported Android slot')
            value = token.strip('"')
            slots.add(value[-1])
    require(len(slots) <= 1, 'conflicting Android slot reports')
    return next(iter(slots), None)


def _identity():
    require(platform.system() == 'Linux' and platform.machine() in ('aarch64', 'arm64'),
            'live mode requires Linux aarch64')
    dt = Path('/sys/firmware/devicetree/base')

    def prop(name):
        path = dt / name
        return path.read_bytes().rstrip(b'\0').decode() if path.is_file() else ''

    compatible = prop('compatible').split('\0')
    require(prop('model') in ('OnePlus Pad 3 Pro (OPD2513)', 'OnePlus Pad 3 Pro OPD2513') and
            {'oneplus,iceland-cn', 'qcom,kaanapali'} <= set(compatible), 'unexpected device tree')
    bootconfig = Path('/proc/bootconfig')
    cmdline = Path('/proc/cmdline').read_text()
    slot = _slot(cmdline, bootconfig.read_text() if bootconfig.is_file() else '',
                 prop('chosen/fdt-handoff/stock-bootargs'))
    mountinfo = Path('/proc/self/mountinfo').read_text().splitlines()
    roots = [line.split(' - ', 1)[1].split()[0] for line in mountinfo if line.split()[4] == '/']
    ram = len(roots) == 1 and roots[0] in ('rootfs', 'ramfs', 'tmpfs')
    uboot = prop('chosen/u-boot,version')
    mode = prop('chosen/u-boot,abl-boot-mode')
    environment = 'uboot-ram' if ram and uboot and mode == 'normal' else 'other-linux'
    session = str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    return dict(model='OPD2513', slot=slot, boot_environment=environment,
                boot_session=session, mode='live')


def _devices(*, allow_stock=False, survey=False):
    """Find partitions by labels, never by SCSI enumeration order."""
    wanted = {'unixnu', 'userdata', 'boot_a', 'boot_b'}
    parts = {}
    for node in Path('/sys/class/block').iterdir():
        if not (node / 'partition').is_file():
            continue
        info = dict(line.split('=', 1) for line in (node / 'uevent').read_text().splitlines() if '=' in line)
        name = info.get('PARTNAME', '')
        if name.casefold() not in wanted:
            continue
        require(name in wanted and name not in parts, 'duplicate or ambiguous partition label')
        parts[name] = node.resolve(strict=True)
    require(set(parts) == wanted or (allow_stock and set(parts) == wanted - {'unixnu'}),
            'missing required partitions')
    lun = parts.get('unixnu', parts['userdata']).parent
    boot = parts['boot_b'].parent
    require(lun != boot and parts['userdata'].parent == lun and parts['boot_a'].parent == boot,
            'unexpected OPD2513 LUN mapping')
    for disk in (lun, boot):
        require(re.fullmatch(r'sd[a-z]+', disk.name) and
                int((disk / 'queue/logical_block_size').read_text()) == BLOCK and
                int((disk / 'removable').read_text()) == 0 and
                any('ufs' in component.lower() for component in disk.parts),
                'expected a 4 KiB UFS disk')
    # A survey can read just the two GPT regions of another Android-only
    # capacity. Existing partitions and all writer paths stay strictly fixed.
    if not (survey and allow_stock and 'unixnu' not in parts):
        require(_capacity(lun) == DISK_BYTES, '已有分区或存储容量不受支持，已停止')
    mounted = {line.split()[2] for line in Path('/proc/self/mountinfo').read_text().splitlines()}
    for node in (*parts.values(), lun, boot):
        require((node / 'dev').read_text().strip() not in mounted and not any((node / 'holders').iterdir()),
                f'mounted or held block device: {node.name}')
    if 'unixnu' in parts:
        # First-install resume and maintenance both consult this inventory
        # before reading their legacy records, including the reserved tail.
        node = parts['unixnu']
        require(_capacity(node) == layout.MACOS_BYTES and
                int((node / 'start').read_text()) * 512 == layout.MACOS_FIRST * BLOCK,
                'unixnu 分区位置或容量不匹配，已停止检查')
        _reject_unified(_block(node, 0, BLOCK))
    return parts


def _capacity(node):
    # Linux sysfs reports start/size in 512-byte units, even on 4 KiB media.
    return int((node / 'size').read_text()) * 512


def _block(node, offset, size):
    require(offset >= 0 and size > 0 and offset % BLOCK == size % BLOCK == 0 and
            offset + size <= _capacity(node), 'invalid block read range')
    major, minor = map(int, (node / 'dev').read_text().split(':'))
    path = Path('/dev') / node.name
    require(stat.S_ISBLK(path.lstat().st_mode), 'expected Linux block node')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISBLK(info.st_mode) and info.st_rdev == os.makedev(major, minor),
                'device number mismatch')
        data = os.pread(fd, size, offset)
        require(len(data) == size, 'short block read')
        return data
    finally:
        os.close(fd)


def _check_mapping(gpt, parts, labels):
    for label in labels:
        row, node = layout.partition(gpt, label), parts[label]
        props = (node / 'uevent').read_text().splitlines()
        require(f"PARTUUID={row['guid']}" in props and int((node / 'partition').read_text()) == row['index']
                and _capacity(node) == (row['end'] - row['start'] + 1) * BLOCK
                and int((node / 'start').read_text()) * 512 == row['start'] * BLOCK,
                f'kernel and GPT disagree for {label}')


def _live():
    identity = _identity()
    parts = _devices()
    lun, boot = parts['unixnu'].parent, parts['boot_b'].parent
    identity['disk_bytes'] = _capacity(lun)
    require(identity['disk_bytes'] == DISK_BYTES, '主存储容量已变化')
    primary = _block(lun, 0, 6 * BLOCK)
    secondary = _block(lun, identity['disk_bytes'] - 5 * BLOCK, 5 * BLOCK)
    gpt = _disk(primary, secondary)
    _check_mapping(gpt, parts, ('unixnu', 'userdata'))
    require(_capacity(parts['unixnu']) == layout.MACOS_BYTES and
            layout.partition(gpt, 'unixnu')['start'] == layout.MACOS_FIRST,
            'wrong unixnu partition')
    root = _legacy_root(_block(parts['unixnu'], 0, BLOCK))
    boot_bytes = _capacity(boot)
    require(boot_bytes % BLOCK == 0, 'unaligned boot LUN')
    # This LUN has its own table geometry. Bound both reads via the verified
    # GPT header and check the two copies before trusting any boot offsets.
    boot_gpt = read_gpt(lambda lba, count: _block(boot, lba * BLOCK, count * BLOCK),
                        BLOCK, boot_bytes // BLOCK)
    _check_mapping(boot_gpt, parts, ('boot_a', 'boot_b'))
    require(layout.partition(boot_gpt, 'boot_b')['start'] == 379830 and
            all(_capacity(parts[name]) == BOOT_BYTES for name in ('boot_a', 'boot_b')),
            'wrong Android boot partition geometry')
    identity['boot_gpt_sha256'] = digest(boot_gpt.primary + boot_gpt.backup)
    identity['boot_partitions'] = [layout.partition(boot_gpt, name) for name in ('boot_a', 'boot_b')]
    identity['boot_a_sha256'] = digest(_block(parts['boot_a'], 0, BOOT_BYTES))
    files = {
        'gpt-primary.img': primary, 'gpt-backup.img': secondary,
        'boot_b.img': _block(parts['boot_b'], 0, BOOT_BYTES),
        'root-header.bin': root,
        'metadata.bin': _block(parts['unixnu'], layout.ROOT_BLOCKS * BLOCK, SNAPSHOT['metadata.bin']),
    }
    require(_devices() == parts, 'block inventory changed during inspection')
    return identity, files


def _simulation(folder):
    folder = Path(folder)
    require(folder.is_dir() and not folder.is_symlink(), 'expected simulation directory')
    config = json.loads(regular(folder / 'device.json', 4096, exact=False))
    require(isinstance(config, dict) and set(config) == {'model', 'slot', 'disk_bytes', 'boot_environment'},
            'invalid simulation profile')
    files = {'root-header.bin': _legacy_root(regular(folder / 'root-header.bin', BLOCK, exact=False))}
    config.update(mode='simulation', boot_session=None, boot_gpt_sha256=None, boot_partitions=[],
                  boot_a_sha256=digest(regular(folder / 'boot_a.img', BOOT_BYTES)))
    files.update({key: regular(folder / key, size) for key, size in SNAPSHOT.items() if key not in files})
    return config, files


def capture(simulate=None):
    identity, files = _live() if simulate is None else _simulation(simulate)
    require(identity['model'] == 'OPD2513' and identity['disk_bytes'] == DISK_BYTES,
            'unsupported model or capacity')
    require(identity['slot'] in ('b', None), 'only the Android B profile is supported')
    require(identity['boot_environment'] in ('uboot-ram', 'other-linux'), 'unknown boot environment')
    require(identity['boot_a_sha256'] == ANDROID_SHA256, 'unrecognized Android boot_a')
    report = validate_snapshot(files)
    report.update(identity, metadata_sha256=digest(files['metadata.bin']),
                  gpt_sha256=digest(files['gpt-primary.img'] + files['gpt-backup.img']))
    return report, files


def probe(simulate=None):
    """Return a JSON-ready read-only inventory. None selects Linux live mode."""
    return capture(simulate)[0]


def source_args(parser):
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--simulate', type=Path, metavar='DIR')
    source.add_argument('--live', action='store_true')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    source_args(parser)
    args = parser.parse_args()
    try:
        print(json.dumps(probe(args.simulate), indent=2))
    except (ValueError, OSError, struct.error) as error:
        parser.error(str(error))
