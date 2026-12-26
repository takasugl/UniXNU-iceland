#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Patch a private copy of the OPD2513 U-Boot ABL reader, never the checkout."""
from pathlib import Path
import hashlib

HERE = Path(__file__).resolve().parent
SOURCE = Path('arch/arm/mach-snapdragon/abl_boot_mode.c')
ORIGINAL = 'd1b9722f0437a6a630f686c7eb3b6277c82486eeee687004080c89caf8d6d1ef'


def patch(tree):
    path = Path(tree) / SOURCE
    if hashlib.sha256(path.read_bytes()).hexdigest() != ORIGINAL:
        raise ValueError('unknown ABL mode reader')
    text = path.read_text()

    def replace(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError('unexpected U-Boot context: ' + old)
        text = text.replace(old, new)

    replace('char source[160];', 'char source[160];\n\tchar config_slot;\n\tchar cmdline_slot;')
    marker = 'static unsigned int abl_bm_le32('
    replace(marker, '#include "abl_slot.h"\n\n' + marker)
    replace('unsigned long, unsigned long), char *dst)', 'unsigned long, unsigned long), char *dst, char *slot)')
    marker = 'abl_bm_bootconfig_text((const char *)hdr - size, size, dst);'
    replace(marker, 'ice_slots((const char *)hdr - size, size, 1, slot);\n\t' + marker)
    marker = "bm->oplus[0] = '\\0';"
    replace(marker, 'bm->config_slot = bm->cmdline_slot = 0;\n\t' + marker)
    marker = 'abl_bm_cmdline(bootargs, len, "oplusboot.mode=", bm->oplus);'
    replace(marker, 'ice_slots(bootargs, len, 0, &bm->cmdline_slot);\n\t\t\t' + marker)
    replace('abl_bm_bootconfig(rs, re, mem_ok, bm->bootconfig);',
            'abl_bm_bootconfig(rs, re, mem_ok, bm->bootconfig, &bm->config_slot);')
    marker = 'env_set("abl_boot_mode", abl_bm.mode);'
    replace(marker, marker + '\n\tenv_set("abl_slot_arg", ice_slot_arg(abl_bm.config_slot, abl_bm.cmdline_slot));')
    path.write_text(text)
    (path.parent / 'abl_slot.h').write_bytes((HERE / 'abl_slot.h').read_bytes())


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('uboot_copy', type=Path, help='disposable OPD2513 U-Boot source copy')
    patch(parser.parse_args().uboot_copy)
