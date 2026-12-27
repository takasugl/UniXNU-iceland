#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Print the EDK II -D arguments for one local first-install ESP.

Run `python3 -B uefi_flags.py /path/to/payload.img` after validating the
complete local build and before building its FD. Replace the two existing
SHIM_BOOT_BYTES/CRC32 defines with this output. Build the FD with the patched
Iceland shim UEFI source, then use exactly the same ESP for BootShim. Regenerate
for every update to a first-install system. Older systems keep their old flags.

Apply iceland-uefi-adt.patch only in a separate copy of the shim-enabled
UEFI tree. The required source files under Platforms/OnePlus/icelandPkg are
  iceland.dsc
    92f79f74b71df5855ca76d220e1a300ab2ba9d470f9e19ca7abf15122ee6a045
  Drivers/IcelandBootMemoryDxe/IcelandBootMemoryDxe.c
    c045c109cc67c90fdffbf846db2a00e9011f876dab56fb0e22d93a00342acdb5
"""
import argparse
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iceland_firstboot as fb
from iceland_layout import require
from iceland_probe import regular


def defines(esp: bytes) -> dict[str, str]:
    """Recheck FAT, boot policy, /chosen and unique placeholders before locating values."""
    require(type(esp) is bytes and len(esp) == fb.ESP, 'expected a first-install ESP')
    config, kernel, seed = fb._payload_files(memoryview(esp), first=True)
    fb._check_config(config)
    fb.verify_kernel(kernel, seed)

    def offset(name):
        return str(esp.index(name.ljust(32, b'\0')) + 36)

    return {
        'ICELAND_SHIM_BOOT_BYTES': str(len(esp)),
        'ICELAND_SHIM_BOOT_CRC32': f'{zlib.crc32(esp):#010x}',
        'ICELAND_FIRST_ADT': 'TRUE',
        'ICELAND_FIRST_CHIP_OFFSET': offset(b'unique-chip-id'),
        'ICELAND_FIRST_SEED_OFFSET': offset(b'random-seed'),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('esp', type=Path)
    args = parser.parse_args()
    try:
        options = defines(regular(args.esp, fb.ESP))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(' '.join(f'-D {name}={value}' for name, value in options.items()))


if __name__ == '__main__':
    main()
