#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Smoke test the loader.env dispatch and Linux v2 offsets with shell stubs.

This is a test of the command sequence. The host shell is not U-Boot's Hush.
No firmware, block device or hardware commands are available to the stubs.
"""
from pathlib import Path
import subprocess
import unittest

ENV = dict(line.split('=', 1) for line in Path(__file__).with_name('loader.env').read_text().splitlines())
RUN = r'''
set -uf
setenv() { local key=$1; shift; printf -v "$key" '%s' "$*"; }
run() { eval "${!1}"; }
scsi() { test "$*" = scan; }
iceland_menu() { [ "$graphic" = on ] || return 1; opd_menu_choice=$choice; }
bootmenu() { test "$1" = 5 || exit 90; opd_menu_choice=$choice; echo text; }
qcom_reboot_mode() { echo "reboot $*"; exit 0; }
qcom_android_chain() { echo "android $*"; [ "$failure" = android ] && return 1; exit 0; }
ice_next() { echo trial; [ "$failure" = trial ] || [ "$failure" = macos ] || exit 0; return 1; }
iceland_chain() { echo embedded; [ "$failure" = macos ] && return 1; exit 0; }
ice_rescue() { echo rescue; [ "$failure" = sha ] && return 1; run fastboot_android; }
fdt() { [ "$failure" != dtb ]; }
setexpr.l() {
    case "$2" in
        '*980000008') ksz=28bfa00;;
        '*980000010') rsz=4dce383;;
        *) exit 91;;
    esac
}
setexpr() {
    local left=${2#0x} right=${4#0x} n
    case "$3" in
        +) n=$((16#$left + 16#$right));;
        /) n=$((16#$left / 16#$right));;
        '*') n=$((16#$left * 16#$right));;
        *) exit 92;;
    esac
    printf -v "$1" '%x' "$n"
}
bootefi() { echo "$bootargs"; echo "bootefi $*"; exit 0; }
run bootcmd
exit 93
'''


class EnvTests(unittest.TestCase):
    def boot(self, choice='macos', failure='none', slot='b', graphic='on', mode='normal'):
        env = dict(ENV, PATH='/dev/null', graphic=graphic, choice=choice, failure=failure,
                   abl_boot_mode=mode, ice_abl_slot=slot)
        result = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c', RUN],
                                env=env, check=True, stdout=subprocess.PIPE, text=True, timeout=3)
        return result.stdout.splitlines()

    def test_macos_failures(self):
        self.assertEqual(self.boot()[-1], 'trial')
        self.assertEqual(self.boot(failure='trial')[-2:], ['trial', 'embedded'])
        self.assertEqual(self.boot(failure='macos')[-3:], ['trial', 'embedded', 'android scsi boot_a'])

    def test_other_routes(self):
        self.assertEqual(self.boot(choice='bootloader')[-1], 'reboot bootloader')
        self.assertEqual(self.boot(choice='android')[-1], 'android scsi boot_a')
        self.assertEqual(self.boot(choice='maintenance', mode='charger')[-1], 'android scsi boot_a')
        self.assertEqual(self.boot(choice='android', failure='android')[-1], 'reboot bootloader')
        self.assertEqual(self.boot(choice='android', graphic='off')[-2:], ['text', 'android scsi boot_a'])

    def test_linux_bounds_and_slot(self):
        kaddr, ksz, rsz = 0x980001000, 0x28bfa00, 0x4dce383
        raddr = kaddr + ((ksz + 4095) & -4096)
        daddr = raddr + ((rsz + 4095) & -4096)
        for slot in ('a', 'b', 'unknown'):
            lines = self.boot(choice='maintenance', slot=slot)
            self.assertEqual(lines[-3:], ['rescue', ENV['kit_bootargs'] + ' ice.abl_slot=' + slot,
                             f'bootefi {kaddr:x}:{ksz:x} {raddr:x}:{rsz:x} {daddr:x}'])
        for failure in ('sha', 'dtb'):
            self.assertEqual(self.boot(choice='maintenance', failure=failure)[-2:],
                             ['rescue', 'reboot bootloader'])


if __name__ == '__main__':
    unittest.main()
