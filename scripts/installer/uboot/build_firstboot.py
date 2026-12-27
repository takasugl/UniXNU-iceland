#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
r"""Compile a four-way OPD2513 loader and an unsigned, local first-install template.

Use an isolated Linux build machine with Python 3.11+, the OPD2513 Linux
U-Boot sources, aarch64-linux-gnu- tools, fdtget and the UniXNU scripts.
Prepare menu.bmp with render.py on macOS and supply a trusted newly built kit.

  python3 -B build_firstboot.py --uboot "$OPD/u-boot" --boot-files "$OPD/boot" \
    --menu menu.bmp --kit linux-efi-kit.img --packed BootShim.gz \
    --kernel kernel.macho --seed BASE.dbr --output "$OUT/first"

--packed is exactly one gzip stream, without Android headers, DTB or padding.
Use the clean BASE.dbr produced by iceland_clean.py seed. Never use a personal
overlay, disk dump or account-bearing seed. The caller must independently
review the build inputs and authenticate the resulting template for release.
There is no signing, USB access, partition writing or boot slot selection here.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_clean as clean
import iceland_firstboot as fb
import iceland_update as updates
from iceland_layout import BLOCK, require
from iceland_probe import digest, regular, _inflate

M = 1 << 20
KERNEL = '86a6a0196c6c4bfacf80c2f6f54dbef68724c3bf5ae1b6196a45dd46c095a8b2'
DTB = 'ab6d023076906ab5b44a317356cc7bc9bbbe271a6c4a9637d9a19f19ba0bd399'
ANDROID_CHAIN = '82e100b831d9eed3ad37ecb077ab4343c28aceb110b01f73d2c8c81e49f3c8e6'
DEFCONFIG = '2c5ef039cbf50a0421bf2703815a8f0e3517f6e151aa80c1055fc3be2b82f140'
BMP_BYTES = 24422454


def kit_info(blob):
    require(4 * BLOCK <= len(blob) <= 192 * M and not len(blob) % BLOCK
            and blob[:8] == b'ANDROID!' and struct.unpack_from('<II', blob, 36) == (BLOCK, 2),
            'expected a resident Android v2 Linux kit')
    kernel, ramdisk = struct.unpack_from('<I4xI', blob, 8)
    dtb, = struct.unpack_from('<I', blob, 1648)
    view = memoryview(blob)
    pos, parts = BLOCK, []
    for size in (kernel, ramdisk, dtb):
        end = pos + size
        aligned = end + (-end % BLOCK)
        require(0 < size and aligned <= len(blob) and not any(view[end:aligned]),
                'bad kit length or padding')
        parts.append(view[pos:end])
        pos = aligned
    require(pos == len(blob) and digest(parts[0]) == KERNEL and digest(parts[2]) == DTB
            and parts[1][:4] == b'\x02\x21\x4c\x18', 'wrong kernel, DTB or initramfs')
    return len(blob), digest(blob)


def artwork(path):
    bmp = regular(path, BMP_BYTES)
    require(bmp[:2] == b'BM' and struct.unpack_from('<I', bmp, 2)[0] == BMP_BYTES
            and struct.unpack_from('<IIIIHHI', bmp, 10) == (54, 40, 3392, 2400, 1, 24, 0),
            'expected the native 24-bit BMP3 produced by render.py')
    return gzip.compress(bmp, compresslevel=9, mtime=0)


def sources(size, sha, packed, raw, art):
    """Emit C constants and the environment size marker from the very same inputs."""
    def array(data):
        return ',\n'.join(','.join(map(str, data[i:i+32])) for i in range(0, len(data), 32))

    values = dict(REPO=updates.REPO, PACKED_SIZE=str(len(packed)), RAW_SIZE=str(len(raw)),
                  KIT_SIZE=str(size), ORIGIN_SHA_BYTES=array(bytes.fromhex(fb.STOCK_B_SHA256)),
                  KIT_SHA_BYTES=array(bytes.fromhex(sha)),
                  PACKED_SHA_BYTES=array(bytes.fromhex(digest(packed))),
                  RAW_SHA_BYTES=array(bytes.fromhex(digest(raw))), GZIP_BMP_BYTES=array(art))
    header = (HERE / 'iceland_image.h.in').read_text()
    for key, value in values.items():
        token = '@' + key + '@'
        require(header.count(token) == 1, 'unexpected iceland_image.h.in')
        header = header.replace(token, value)
    lines = (HERE / 'loader.env').read_bytes().splitlines()
    require('@' not in header and digest(b'\0'.join(lines)) == fb.ENV_SHA256,
            'unqualified menu or header template')
    env = b'\n'.join(lines).decode('ascii') + f'\nice_first_kit_size={size}\n'
    return header, env


def check_config(config):
    options = set(config.splitlines())
    for flag in ('FASTBOOT_FLASH', 'FAT_WRITE', 'EXT4_WRITE', 'USE_PREBOOT', 'CMD_USB_MASS_STORAGE',
                 'USB_FUNCTION_MASS_STORAGE', 'DFU', 'MMC'):
        require(f'CONFIG_{flag}=y' not in options, f'unexpected U-Boot option {flag}')
    for flag in ('SCSI', 'UFS', 'UFS_QCOM', 'CMD_UFS', 'CMD_SCSI', 'CMD_BOOTEFI', 'CMD_BOOTEFI_BINARY',
                 'OF_BOARD_SETUP', 'CMD_FDT', 'CMD_SETEXPR', 'CMD_BOOTMENU', 'BUTTON_REMAP_PHONE_KEYS',
                 'QCOM_ABL_BOOT_MODE',
                 'BMP_24BPP', 'CMD_BMP', 'GZIP', 'SHA256', 'EFI_DISK_WRITE_BLKMAP_ONLY', 'ENV_IS_NOWHERE'):
        require(f'CONFIG_{flag}=y' in options, f'missing U-Boot option {flag}')


def compile_loader(uboot, boot_files, header, env):
    """Only edit files inside a fresh disposable copy of a trusted source tree."""
    from linux.make_ram import check_window, BUFFER, WINDOW
    require(sys.platform == 'linux' and uboot.is_dir() and not uboot.is_symlink(),
            'use a Linux host and the OPD2513 U-Boot directory')
    cfg = regular(boot_files / 'uboot-defconfig.in', 16384, exact=False)
    require(digest(cfg) == DEFCONFIG, 'unexpected OPD2513 U-Boot configuration')
    cfg = cfg.decode().replace('@BUFFER_ADDRESS@', hex(BUFFER)).replace('@BUFFER_BYTES@', hex(WINDOW))
    cfg = cfg.replace('opd2513-generated.env', 'opd2513-first.env') + '\nCONFIG_BMP_24BPP=y\n'
    with tempfile.TemporaryDirectory(prefix='ice-first-') as tmp:
        tree, out = Path(tmp) / 'u-boot', Path(tmp) / 'build'
        require(uboot.resolve() not in tree.resolve().parents, 'temporary directory inside U-Boot')
        shutil.copytree(uboot, tree, symlinks=True, ignore=shutil.ignore_patterns('.git'))

        def put(name, text):
            path = tree / name
            require(path.parent.resolve().is_relative_to(tree.resolve()) and not path.is_symlink(),
                    'unexpected link in private U-Boot copy')
            path.write_text(text)

        soc = 'arch/arm/mach-snapdragon/'
        chain = regular(tree / soc / 'android_chain.c', 65536, exact=False)
        require(digest(chain) == ANDROID_CHAIN, 'unexpected Android boot chain')
        put(soc + 'iceland_image.h', header)
        put(soc + 'android_chain.c', chain.decode() + '\n' + (HERE / 'iceland_chain.inc').read_text()
            + '\n' + (HERE / 'maint.inc').read_text() + '\n')
        makefile = (tree / 'cmd/Makefile').read_text()
        entry = 'obj-y += opd_menu.o\n'
        if entry not in makefile:
            line = 'obj-$(CONFIG_CMD_BUTTON) += button.o\n'
            makefile = makefile.replace(line, line + entry)
        require(makefile.count('opd_menu.o') == 1 and entry in makefile, 'wrong menu object rule')
        put('cmd/Makefile', makefile)
        put('cmd/opd_menu.c', (HERE / 'opd_menu.c').read_text())
        put('board/qualcomm/opd2513-first.env', env)
        put('configs/opd2513_first_defconfig', cfg)
        make = ['make', '-s', '-C', tree, f'O={out}', 'ARCH=arm', 'CROSS_COMPILE=aarch64-linux-gnu-']
        private = dict(os.environ, SOURCE_DATE_EPOCH='1798214400', KBUILD_BUILD_USER='iceland',
                       KBUILD_BUILD_HOST='opd2513', TZ='UTC', LC_ALL='C')
        for arg in ('opd2513_first_defconfig', '-j4'):
            sp.run(make + [arg], env=private, check=True, stdout=sys.stderr)
        check_window(out / 'u-boot.dtb', '/memory@a6400000')
        check_config((out / '.config').read_text())
        return regular(out / 'u-boot.bin', 8 * M, exact=False)


def build(args):
    dest = args.output.absolute()
    require(not os.path.lexists(dest) and dest.parent.is_dir()
            and not any((p / '.git').exists() for p in dest.resolve().parents),
            'choose an unused destination outside the source tree')
    size, sha = kit_info(regular(args.kit, 192 * M, exact=False))
    seed = regular(args.seed, fb.ESP, exact=False)
    kernel = regular(args.kernel, fb.ESP, exact=False)
    sid, _, _ = clean._unpack(seed)
    require(fb.verify_kernel(kernel, seed) == sid, 'kernel and Data policy disagree')
    packed = regular(args.packed, 92 * M, exact=False)
    total = fb.SHIM + fb.UEFI + fb.ESP
    raw, used = _inflate(packed, total)
    require(39 * M < used == len(packed) < 92 * M and len(raw) == total, 'invalid BootShim stream')
    config, embedded, base = fb._payload_files(memoryview(raw)[fb.SHIM + fb.UEFI:])
    fb._check_config(config)
    require(embedded == kernel and base == seed, 'FAT payload does not match clean build inputs')
    pins = dict(kernel_sha256=digest(kernel), seed_sha256=digest(seed), kit_size=size, kit_sha256=sha)
    del kernel, embedded, base, seed
    art = artwork(args.menu)
    header, env = sources(size, sha, packed, raw, art)
    del raw
    binary = compile_loader(args.uboot, args.boot_files, header, env)
    require(art in binary, 'compiled menu artwork is missing')
    loader = gzip.compress(binary, compresslevel=9, mtime=0)
    template = fb.export_template(loader, packed, **pins)
    require(kit_info(regular(args.kit, 192 * M, exact=False)) == (size, sha),
            'maintenance kit changed during the build')
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix='.ice-first-') as tmp:
        stage = Path(tmp) / 'release'
        stage.mkdir(mode=0o700)
        path = stage / 'template.bin'
        path.write_bytes(template)
        (stage / 'loader.gz').write_bytes(loader)
        report = fb.verify_template(regular(path, len(template)), template_sha256=digest(template),
                                    kit_size=size, kit_sha256=sha)
        report.update(model='OPD2513', default='macos', loader_bytes=len(loader),
                      device_tested=False, signed=False)
        metadata = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        (stage / 'build.json').write_bytes(metadata)
        (stage / 'SHA256SUMS').write_text(f'{digest(template)}  template.bin\n{digest(metadata)}  build.json\n'
                                          f'{digest(loader)}  loader.gz\n')
        require(not os.path.lexists(dest), 'destination appeared during build')
        stage.rename(dest)
    return report


def parser():
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('uboot', 'boot-files', 'menu', 'kit', 'packed', 'kernel', 'seed', 'output'):
        result.add_argument('--' + name, type=Path, required=True)
    return result


if __name__ == '__main__':
    os.umask(0o077)
    cli = parser()
    try:
        print(json.dumps(build(cli.parse_args()), indent=2))
    except (OSError, ValueError, sp.CalledProcessError) as exc:
        cli.error(str(exc))
