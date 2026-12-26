#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Build two RAM boot images from supplied OPD2513 sources. No USB I/O."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

if __package__:
    from . import abl_slot, start
else:
    import abl_slot
    import start

MARKER = start.MARKER
BUFFER = 0x980000000
WINDOW = 0x40000000


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def prop(dtb, node, name, mode='s'):
    return sp.check_output(['fdtget', '-t', mode, dtb, node, name], text=True).strip()


def check_window(dtb, node):
    cells = [int(s, 16) for s in prop(dtb, node, 'reg', 'x').split()]
    for hi, lo, shi, slo in zip(*[iter(cells)]*4, strict=True):
        addr = hi << 32 | lo
        size = shi << 32 | slo
        if addr <= BUFFER and BUFFER + WINDOW <= addr + size:
            return
    raise ValueError(f'no contiguous 1 GiB download window in {node}')


def check_inputs(args):
    check_window(args.handoff, '/memory@a0000000')
    check_window(args.stock_dtb, '/memory')
    check(prop(args.handoff, '/', 'model') in ('OnePlus Pad 3 Pro (OPD2513)', 'OnePlus Pad 3 Pro OPD2513'),
          'wrong board model')
    check({'oneplus,iceland-cn', 'qcom,kaanapali'} <= set(prop(args.handoff, '/', 'compatible').split()),
          'unexpected board or SoC')
    for node, value in (
        ('/soc@0/ufs@1d84000', 'okay'),
        ('/soc@0/display-subsystem@9800000/displayport-controller@9ad2000', 'disabled'),
        ('/chosen/framebuffer@fc800000', 'disabled')):
        check(prop(args.handoff, node, 'status') == value, f'unexpected {node} status')
    with args.kernel.open('rb') as stream:
        header = stream.read(64)
        check(header[:2] == b'MZ' and header[56:60] == b'ARM\x64', 'expected an EFI arm64 Image')
    with args.initramfs.open('rb') as stream:
        check(stream.read(4) == b'\x02\x21\x4c\x18', 'expected a legacy LZ4 initramfs')


def ram_loader(tmp, args):
    tree, build = tmp / 'u-boot', tmp / 'build'
    sp.run(['cp', '-a', args.uboot, tree], check=True)
    abl_slot.patch(tree, first_install=args.first_install)
    cfg = (args.boot_files / 'uboot-defconfig.in').read_text().replace(
        '@BUFFER_ADDRESS@', hex(BUFFER)).replace('@BUFFER_BYTES@', hex(WINDOW))
    for option in ('SCSI', 'UFS', 'UFS_QCOM', 'CMD_UFS', 'CMD_SCSI'):
        cfg = cfg.replace(f'CONFIG_{option}=y', f'# CONFIG_{option} is not set')
    (tree / 'configs/opd2513_generated_defconfig').write_text(cfg)
    src = (args.boot_files / 'uboot.env.in').read_text().splitlines()
    lines = [line.replace('@BUFFER_ADDRESS@', hex(BUFFER)) for line in src
             if not line.startswith(('head', 'ufs_', 'menu_', 'padlinux_', 'bootcmd='))]
    lines.append(f'bootcmd=echo {MARKER}; run fastboot_loop')
    env = '\n'.join(lines) + '\n'
    old = 'setenv bootargs ${kit_bootargs};'
    check(env.count(old) == 1 and 'scsi ' not in env and 'ext4load' not in env, 'unexpected RAM boot commands')
    # If primary entries reached disk before their header, only the backup GPT is valid.
    # Linux needs "gpt" to enumerate it. Recovery still checks both raw copies and the plan.
    extra = ' ${abl_unlock_arg} gpt' if args.first_install else ''
    env = env.replace(old, 'setenv bootargs ${kit_bootargs} ${abl_slot_arg}' + extra + ';')
    (tree / 'board/qualcomm/opd2513-generated.env').write_text(env)
    make = ['make', '-s', '-C', tree, f'O={build}', 'ARCH=arm', 'CROSS_COMPILE=aarch64-linux-gnu-']
    for arg in ('opd2513_generated_defconfig', '-j4'):
        sp.run(make + [arg], check=True, stdout=sys.stderr)
    check_window(build / 'u-boot.dtb', '/memory@a6400000')
    image = (build / 'u-boot.bin').read_bytes()
    settings = (build / '.config').read_text().splitlines()
    for option in (f'FASTBOOT_BUF_SIZE={hex(WINDOW)}', f'FASTBOOT_BUF_ADDR={hex(BUFFER)}', 'CMD_BOOTEFI=y',
                   'OF_BOARD_SETUP=y', 'QCOM_ABL_BOOT_MODE=y', 'FASTBOOT_CMD_OEM_CONSOLE=y', 'ENV_IS_NOWHERE=y'):
        check(f'CONFIG_{option}' in settings, f'missing {option}')
    for option in ('SCSI', 'UFS', 'MMC', 'DFU', 'FASTBOOT_FLASH', 'USE_PREBOOT', 'FAT_WRITE', 'EXT4_WRITE'):
        check(f'CONFIG_{option}=y' not in settings, f'unexpected {option}')
    for text in (MARKER, 'ice.abl_slot=a', 'ice.abl_slot=b', '${abl_slot_arg}', 'rdinit=/rescue/mainline-init'):
        check(text.encode() in image, f'missing {text}')
    blob = gzip.compress(image, mtime=0)
    # OPD2513 GKI v4, no ramdisk or command line. Do not embed an original boot partition.
    header = struct.pack('<8s9I', b'ANDROID!', len(blob), 0, 0, 1584, 0, 0, 0, 0, 4)
    data = header.ljust(4096, b'\0') + blob + bytes(-len(blob) % 4096)
    check(len(data) < 1048576 and gzip.decompress(data[4096:]) == image, 'loader round trip')
    return data


def make_kit(tmp, args):
    kit = tmp / 'kit.img'
    sp.run([sys.executable, '-B', args.mkbootimg / 'mkbootimg.py', '--kernel', args.kernel,
            '--ramdisk', args.initramfs, '--dtb', args.handoff, '--base', '0x80000000',
            '--kernel_offset', '0x00080000', '--ramdisk_offset', '0x01000000', '--dtb_offset', '0x01f00000',
            '--header_version', '2', '--pagesize', '4096', '--os_version', '16.0.0',
            '--os_patch_level', '2026-06', '--board', 'opd2513-maint', '--output', kit], check=True)
    check(kit.stat().st_size + 4096 <= WINDOW and not kit.stat().st_size % 4096, 'kit size')
    if args.resident:
        check(kit.stat().st_size <= 192 << 20, 'resident kit too large')
    unpacked = tmp / 'unpacked'
    sp.run([sys.executable, '-B', args.mkbootimg / 'unpack_bootimg.py', '--boot_img', kit,
            '--out', unpacked], check=True)
    for name, source in [('kernel', args.kernel), ('ramdisk', args.initramfs), ('dtb', args.handoff)]:
        check((unpacked / name).read_bytes() == source.read_bytes(), f'{name} mismatch')
    return kit.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('uboot', 'boot-files', 'stock-dtb', 'kernel', 'handoff', 'initramfs', 'mkbootimg', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--resident', action='store_true', help='also verify size for the 192 MiB maintenance slot')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ.setdefault('SOURCE_DATE_EPOCH', '1798214400')
    check(not os.path.lexists(args.output), 'choose a new output directory')
    check_inputs(args)
    # Derive the mode from the actual initramfs. Never let a build flag
    # silently turn an ordinary maintenance kit into a stock installer.
    args.first_install = start.FIRST in start._members(start._inflate(args.initramfs.read_bytes()))
    check(not (args.resident and args.first_install), 'first-install rootfs cannot be resident')
    with tempfile.TemporaryDirectory(prefix='iceland-ram-') as scratch:
        tmp = Path(scratch)
        files = {'boot-uboot.img': ram_loader(tmp, args), 'linux-efi-kit.img': make_kit(tmp, args)}
        report = start.describe(files, resident=args.resident)
        check(report['first_install'] == args.first_install, 'initramfs changed during build')
        args.output.mkdir(parents=True)
        with (args.output / 'SHA256SUMS').open('x') as sums:
            for name, data in files.items():
                (args.output / name).write_bytes(data)
                print(hashlib.sha256(data).hexdigest(), ' ' + name, file=sums)
        blob = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        (args.output / 'manifest.json').write_bytes(blob)
        print('manifest SHA-256', hashlib.sha256(blob).hexdigest())


if __name__ == '__main__':
    main()
