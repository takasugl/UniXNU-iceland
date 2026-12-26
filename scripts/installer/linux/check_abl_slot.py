#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0+
"""Compile and exercise the actual v4 trailer/slot parser on synthetic inputs."""
from pathlib import Path
import argparse
import shutil
import subprocess
import tempfile
if __package__:
    from . import abl_slot
else:
    import abl_slot

C_TEST = r"""
static unsigned char ram[256];
#ifdef ICELAND_FIRST_INSTALL
static int unlocked;
#endif
static int valid(unsigned long p, unsigned long len)
{
    return p >= (unsigned long)ram && len <= sizeof(ram) &&
           p - (unsigned long)ram <= sizeof(ram) - len;
}
static char read_slot(const char *text, const char *args, int padding, int fault)
{
    char mode[16], slot = 0, cmdline = 0;
    const char *arg;
    unsigned int n = strlen(text), check = 0;
    assert(n + BOOTCONFIG_TRAILER + padding <= sizeof(ram));
    memset(ram, 0, sizeof(ram));
    memcpy(ram, text, n);
    for (unsigned i = 0; i < n; i++)
        check += ram[i];
    memcpy(ram + n, &n, 4);
    memcpy(ram + n + 4, &check, 4);
    memcpy(ram + n + 8, BOOTCONFIG_MAGIC, BOOTCONFIG_MAGIC_LEN);
    if (fault == 1) ram[n + 4] ^= 0x80;
    if (fault == 2) ram[n + 3] = 0x40;
    if (fault == 3) ram[n + 8] = 0;
    unsigned long end = (unsigned long)ram + n + BOOTCONFIG_TRAILER + padding;
#ifdef ICELAND_FIRST_INSTALL
    char config_unlock = 0, cmdline_unlock = 0;
    abl_bm_bootconfig((unsigned long)ram, end, valid, mode, &slot, &config_unlock);
    ice_unlock_fields(args, strlen(args), 0, &cmdline_unlock);
    const char *unlock = ice_unlock_arg(config_unlock, cmdline_unlock);
    assert(!unlock || !strcmp(unlock, "ice.abl_unlocked=1"));
    unlocked = unlock != NULL;
#else
    abl_bm_bootconfig((unsigned long)ram, end, valid, mode, &slot);
#endif
    ice_slots(args, strlen(args), 0, &cmdline);
    arg = ice_slot_arg(slot, cmdline);
    if (!arg) return '-';
    assert(!strcmp(arg, "ice.abl_slot=a") || !strcmp(arg, "ice.abl_slot=b"));
    return arg[strlen(arg)-1];
}
int main(void) {
    const char *slot = "androidboot.mode = normal\nandroidboot.slot_suffix = \"_b\"\n";
    for (int k=0; k<4; k++) {
        assert(read_slot(slot, "", k, 0) == 'b');
        assert(read_slot(slot, "x=y androidboot.slot=b test", k, 0) == 'b');
        assert(read_slot(slot, "androidboot.slot=a", k, 0) == '-');
        for (int f=1; f<=3; f++)
            assert(read_slot(slot, "androidboot.slot=b", k, f) == '-');
    }
    assert(read_slot("androidboot.slot_suffix=_a", "", 0, 0) == 'a');
    assert(read_slot("androidboot.slot='a';androidboot.slot_suffix=_a", "", 0, 0) == 'a');
    assert(read_slot("androidboot.slot_suffix=_b ;androidboot.slot=a", "", 0, 0) == '-');
    assert(read_slot("androidboot.slot_suffix=_a;androidboot.slot=b;androidboot.slot=b", "", 0, 0) == '-');
    assert(read_slot("androidboot.slot_suffix=_bb", "", 0, 0) == '-');
    assert(read_slot("androidboot.slot_suffix=_b 'a'", "", 0, 0) == '-');
    assert(read_slot("androidboot.slot_suffix=_b", "androidboot.slot=b androidboot.slot=a", 0, 0) == '-');
    assert(read_slot("dummy='x;androidboot.slot=b;'", "", 0, 0) == '-');
    assert(read_slot("# ignored;androidboot.slot=b", "", 0, 0) == '-');
    assert(read_slot("androidboot.mode=normal", "androidboot.slot=b", 0, 0) == '-');
    assert(read_slot("androidboot.slot=\"b", "", 0, 0) == '-');
    assert(read_slot("androidboot.slot_suffix=_b # ok\n", "", 0, 0) == 'b');
#ifdef ICELAND_FIRST_INSTALL
    static const char *proof[] = {
        "androidboot.verifiedbootstate=orange",
        "androidboot.vbmeta.device_state = 'unlocked'",
        "androidboot.flash.locked = \"0\" # end",
        "androidboot.verifiedbootstate=orange;androidboot.flash.locked=0\n"
        "androidboot.vbmeta.device_state=unlocked"
    };
    for (unsigned i = 0; i < sizeof(proof) / sizeof(*proof); i++) {
        for (int padding = 0; padding < 4; padding++) {
            for (int fault = 0; fault <= 3; fault++) {
                read_slot(proof[i], "", padding, fault);
                assert(unlocked == !fault);
            }
        }
        read_slot(proof[i], "androidboot.flash.locked=1", 0, 0);
        assert(!unlocked);
    }
    static const char *bad[] = {
        "androidboot.slot_suffix=_b",
        "androidboot.verifiedbootstate=green",
        "androidboot.verifiedbootstate=orange;androidboot.flash.locked=1",
        "androidboot.flash.locked=1;androidboot.verifiedbootstate=orange",
        "androidboot.flash.locked=0;androidboot.flash.locked=1",
        "androidboot.flash.locked=0;androidboot.vbmeta.device_state=locked",
        "androidboot.vbmeta.device_state=unlocked;androidboot.verifiedbootstate=yellow",
        "androidboot.flash.locked=00",
        "androidboot.flash.locked=0 garbage",
        "androidboot.flash.locked=0;androidboot.vbmeta.device_state",
        "androidboot.verifiedbootstate=orange;androidboot.flash.locked:=1",
        "# androidboot.flash.locked=0",
        "dummy='x;androidboot.flash.locked=0;'",
        "androidboot.flash.locked='0",
        "ice.abl_unlocked=1",
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        read_slot(bad[i], "androidboot.flash.locked=0", 0, 0);
        assert(!unlocked);
    }
    assert(read_slot("androidboot.slot_suffix=_b\nandroidboot.flash.locked=0",
                     "androidboot.slot=b", 0, 0) == 'b' && unlocked);
    puts("PASS first-install bootconfig unlock evidence");
#else
    puts("PASS 36 bootconfig and slot cases");
#endif
}
"""

def verify_parser(uboot, tmp, *, first_install=False):
    t = Path(tmp)
    c = t / abl_slot.SOURCE
    c.parent.mkdir(parents=True)
    shutil.copyfile(uboot / abl_slot.SOURCE, c)
    abl_slot.patch(t, first_install=first_install)
    text = c.read_text()
    unit = ('#include <assert.h>\n#include <string.h>\n#include <stdio.h>\n#define ABL_BM_HOSTTEST\n'
            + text[text.index('#define ABL_BM_LEN'):text.index('static unsigned long abl_bm_addr_prop')]
            + C_TEST)
    c.write_text(unit)
    subprocess.run(['cc', '-O2', '-std=c11', '-Wall', '-Werror', '-Wno-unused-function', c, '-o', t/'test'], check=True)
    subprocess.run([t/'test'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('uboot', type=Path, help='original OPD2513 U-Boot source tree')
    with tempfile.TemporaryDirectory() as tmp:
        tree = parser.parse_args().uboot
        verify_parser(tree, Path(tmp) / 'ordinary')
        verify_parser(tree, Path(tmp) / 'first-install', first_install=True)
