# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a private OPD2513 plus37 diagnostic object. No link, boot or installation.

Only the reviewed pe_kprintf translation unit is covered. Other kernel files,
extensions, the boot chain and persistent media require independent audits.
Use the original trusted Xcode tree and a new output directory outside Git.
The original XNU licence applies to both private local source copies.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

BIN = Path('/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin')
SOURCE = Path('.cache/xnu-work/pexpert/arm/pe_kprintf.c')
OBJECT = Path('build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/pexpert/DEVELOPMENT/pe_kprintf.o')
RECIPE = OBJECT.with_suffix('.o.json')
SOURCE_PIN = '5228204b2c5795af09b37710a46b79028534436b0e0ba0a337f79b6e2af82c36'
RECIPE_PIN = '8d97b7239d4ce5be149a4b5154b6625c2403364c9aa36ed1951857993b133457'
ARM64E = bytes.fromhex('cffaedfe0c000001020000c001000000')
SITES = ('opd2513_ufs_early_init', 'opd2513_ufs_checkpoint', 'opd2513_ufs_heartbeat_flush',
         'opd2513_psci_reset_now', 'opd2513_bsd_checkpoint', 'opd2513_ufs_flush_panic',
         'opd2513_ufs_early_panic', 'opd2513_ufs_panic_screen_flush')
DENIED = tuple('opd_ufs_' + lun + '_' + action for lun in ('unixnu', 'bootb') for action in ('write', 'sync'))
REMOVED = ('opd_ufs_flush', 'opd_ufs_write10_bounded', 'opd_ufs_write10_bootb_locked',
           'opd_chunk_staging', 'opd_write_lba_allowed')
RETAINED = SITES + DENIED + ('ice_diag_ram', 'opd2513_boot_progress_kputc', 'opd2513_log_putc', 'opd_ring',
                            'opd_checkpoints', 'opd_ufs_unixnu_read', 'opd_ufs_unixnu_init',
                            'opd_ufs_unixnu_gpt_check', 'native_ufs_part_read', 'opd_ufs_bootb_read')

# Accept exactly the controller's existing test-unit-ready, wake, capacity
# and read requests. Check before touching the transfer descriptor or doorbell.
POLICY = r'''static bool
ice_diag_command(uint8_t lun, const uint8_t *cdb, size_t n, uint32_t dir, uint32_t offset, uint32_t bytes)
{
    if (!cdb) return false;
    if (dir == 0 && n == 6 && !offset && !bytes) {
        const uint8_t ready[6] = {0};
        const uint8_t wake[6] = {0x1b, 0, 0, 0, 0x10, 0};
        return (lun == 0 && !bcmp(cdb, ready, 6)) ||
               (lun == OPD_WLUN_UFS_DEVICE && !bcmp(cdb, wake, 6));
    }
    if (dir != 2 || offset != OPD_DMA_DATA_OFF || lun > 7) return false;
    if (n == 16) {
        const uint8_t capacity[16] = {0x9e, 0x10, [13] = 32};
        return !lun && bytes == 32 && !bcmp(cdb, capacity, 16);
    }
    if (n != 10 || cdb[0] != 0x28 || cdb[1] || cdb[6] || cdb[9]) return false;
    uint32_t count = ((uint32_t)cdb[7] << 8) | cdb[8];
    return count && count <= OPD_MAX_XFER_SECS && bytes == count * OPD_SECTOR_SIZE;
}

'''
GATE = '''    if (!ice_diag_command(lun, cdb, cdb_len, dir, dma_off, data_len)) return -1;
'''
RAM = r'''static __attribute__((noinline)) void
ice_diag_ram(const char *tag, const char *panic_buf, size_t panic_len)
{
    opd_log_str("\n[RAM] ");
    opd_log_str(tag);
    opd2513_log_putc('\n');
    if (panic_buf) {
        size_t count = panic_len > 65536 ? 65536 : panic_len;
        for (size_t i = 0; i < count; ++i) opd2513_log_putc(panic_buf[i]);
    }
}

'''


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _replace(text, start, stop, replacement=''):
    require(text.count(start) == 1, 'ambiguous start: ' + start)
    left, tail = text.split(start)
    require(stop in tail, 'missing end: ' + stop)
    return left + replacement + tail[tail.index(stop):]


def transform(data):
    require(sha(data) == SOURCE_PIN, 'unknown plus37 diagnostic source')
    text = data.decode()
    # Keep the two RAM buffers observable even when no code exports them.
    text = _replace(text, 'struct __attribute__((packed)) opd2513_log_header', 'static char opd_ring[')
    for name in ('opd_ring', 'opd_checkpoints'):
        text = text.replace('static char ' + name + '[', 'static __attribute__((used)) volatile char ' + name + '[')
    text = _replace(text, 'static uint8_t opd_chunk_staging[', '\n')
    text = _replace(text, 'static bool\nopd_write_lba_allowed(', 'static int\nopd_ufs_scsi(', POLICY)
    text = _replace(text, '\tif (dir == 1) {', '\tif (opd_rd(OPD_REG_UTRLDBR)', GATE)
    text = _replace(text, '\tupiu[1] = ', '\n', '\tupiu[1] = (dir == 2) ? 0x40 : 0;')
    text = _replace(text, 'static int\nopd_ufs_write10_bounded(', 'static bool\nopd_utf16_eq(')
    text = _replace(text, 'static int\nopd_ufs_write10_bootb_locked(', 'int opd_ufs_bootb_init(')
    # Maintain the external ABI. Writers and sync explicitly fail, including
    # callers outside the frozen storage archive. No write is acknowledged.
    for name in DENIED:
        header = re.findall(r'^' + name + r'\([^\n]*\)\n\{\n', text, re.M)
        require(len(header) == 1, 'missing UFS entry point')
        unused = '\t(void)rel_lba; (void)sectors; (void)src; (void)fua;\n' if name.endswith('_write') else ''
        text = _replace(text, header[0], '\n}', header[0] + unused + '\treturn -1;')
    text = _replace(text, 'static bool\nopd_ufs_flush(', '__startup_func\nstatic void\nopd2513_ufs_early_init', RAM)
    # Keep all entry points and the original guardian, reset and screen code.
    # Capture only the tag and panic bytes, never enter UFS in a log callback.
    for name in SITES:
        body = re.findall(r'^' + name + r'\([^\n]*\)\n\{\n(.*?)^}', text, re.M | re.S)
        require(len(body) == 1 and body[0].count('opd_ufs_flush(') == 1, 'unexpected log route: ' + name)
        match = re.search(r'\(void\)opd_ufs_flush\(\d, [01]U?, ([^,\n]+, (?:NULL, 0|panic_buf, panic_len)), [^\n]+\);',
                          body[0])
        require(match is not None, 'unexpected diagnostic payload')
        text = text.replace(match[0], 'ice_diag_ram(' + match[1] + ');', 1)
    require(all(token not in text for token in REMOVED + ('OPD2513LOG01', '0x2A', 'sync10', 'dir == 1'))
            and text.count('opd_ufs_scsi(') == 9 and text.count('ice_diag_ram(') == 9
            and text.count('OPD_LOG_FIRST_LBA') == 2 and text.count(GATE) == 1,
            'unreviewed storage or diagnostic route')
    return text.encode()


def arguments(tree, data):
    require(sha(data) == RECIPE_PIN, 'unknown plus37 build recipe')
    record = json.loads(data.decode().strip().removesuffix(','))
    args = record['arguments']
    require(record['file'] == 'TREE/' + str(SOURCE) and record['output'] == OBJECT.name
            and record['directory'] == 'TREE/' + str(OBJECT.parent) and args.count('.') == 1
            and args[:6] == [str(BIN/'clang'), '-xc', record['file'], '-o', OBJECT.name, '-c'],
            'unexpected diagnostic build')
    args[2] = SOURCE.name
    args[args.index('.')] = record['directory']
    return [s.replace('TREE/', str(tree) + '/') for s in args] + ['-iquote', str(tree/SOURCE.parent)]


def _read(path):
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and path.resolve(strict=True) == path
            and 0 < meta.st_size <= 1 << 20, 'expected regular plus37 input')
    return path.read_bytes()


def _run(folder, args):
    proc = subprocess.run(args, cwd=folder, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                          'TMPDIR': str(folder), 'HOME': str(folder)}, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=90, text=True)
    require(proc.returncode == 0, 'tool failed: ' + proc.stderr[-1024:])
    return proc.stdout, proc.stderr


def check_denials(disassembly):
    for name in DENIED:
        hits = re.findall(r'^[0-9a-f]+ <_' + name + r'>:\n((?:[ \t]*[0-9a-f]+:.*\n)+)', disassembly, re.M)
        require(len(hits) == 1, 'missing or duplicate UFS denial: ' + name)
        lines = [line.partition(':')[2].partition(';')[0].split() for line in hits[0].splitlines()]
        require(lines == [['bti', 'c'], ['mov', 'w0,', '#-0x1'], ['ret']], 'unexpected instructions: ' + name)


def check_routes(listing, relocations):
    # Mach-O emits ltmp0 at the start of __text alongside the first symbol.
    starts = sorted((int(row.split()[0], 16), row.split()[-1]) for row in listing.splitlines()
                    if '(__TEXT,__text)' in row and row != '0000000000000000 (__TEXT,__text) non-external ltmp0')
    header = 'RELOCATION RECORDS FOR [__text]:'
    require(starts and len({address for address, _ in starts}) == len(starts)
            and relocations.count(header) == 1, 'missing or ambiguous diagnostic relocations')
    table = relocations.split(header)[1].split('RELOCATION RECORDS FOR')[0].strip().splitlines()
    require(table and table[0].split() == ['OFFSET', 'TYPE', 'VALUE'], 'unexpected relocation format')
    sites = []
    buffers = []
    allowed = ('_ice_diag_ram', '_PE_parse_boot_argn', '_opd_el1_pac_probe', '_ml_io_map',
               '___stack_chk_fail', '_snprintf', '_strcmp')
    for row in table[1:]:
        address, kind, symbol = row.split()
        at = int(address, 16)
        owner = max(p for p in starts if p[0] <= at)[1]
        require(owner[1:] not in DENIED, 'relocated UFS denial')
        if kind == 'ARM64_RELOC_BRANCH26' and symbol == '_ice_diag_ram':
            sites.append(owner)
        if owner[1:] in SITES and kind == 'ARM64_RELOC_BRANCH26':
            require(symbol in allowed, 'unexpected log callback dependency')
        if owner == '_ice_diag_ram':
            buffers.append((kind, symbol))
    expected = [(kind, symbol) for kind in ('ARM64_RELOC_PAGE21', 'ARM64_RELOC_PAGEOFF12')
                for symbol in ('_opd_ring', '_opd_ring_total')]
    require(sorted(sites) == sorted('_' + name for name in SITES) and sorted(buffers) == sorted(expected),
            'incomplete RAM diagnostic routes')


def build(tree, work):
    require(tree.is_absolute() and work.is_absolute() and tree.resolve(strict=True) == tree
            and work.parent.resolve(strict=True) == work.parent and work.name not in ('', '..', '.git')
            and '.git' not in work.parts and not work.is_relative_to(tree)
            and not any((p/'.git').exists() for p in work.parents)
            and not any(c in str(tree) + str(work) for c in '\n\r,'), 'use new private output outside Git and tree')
    source = _read(tree/SOURCE)
    recipe = _read(tree/RECIPE)
    args = arguments(tree, recipe.replace(os.fsencode(tree), b'TREE'))
    changed = transform(source)
    work.mkdir(mode=0o700)
    reference = None
    for mode, data in (('original', source), ('trial', changed)):
        location = work/mode
        location.mkdir(mode=0o700)
        (location/SOURCE.name).write_bytes(data)
        _, diagnostics = _run(location, args)
        warnings = sorted(row.split('warning: ', 1)[1] for row in diagnostics.splitlines() if 'warning: ' in row)
        obj = _read(location/OBJECT.name)
        require(obj.startswith(ARM64E), 'expected arm64e object')
        listing, _ = _run(location, [BIN/'nm', '-m', OBJECT.name])
        defined = [line.split()[-1] for line in listing.splitlines() if '(undefined)' not in line]
        exports = sorted(line.split()[-1] for line in listing.splitlines()
                         if ') external ' in line and '(undefined)' not in line)
        imports = {line.split()[-1] for line in listing.splitlines() if '(undefined)' in line}
        if mode == 'original':
            require(b'OPD2513LOG01' in obj and '_opd_ufs_flush' in defined and '_opd_ufs_write10_bounded' in defined,
                    'unexpected baseline diagnostics')
            reference = warnings, exports, imports
        else:
            require(reference[:2] == (warnings, exports) and imports <= reference[2],
                    'different compiler diagnostics, external ABI or new dependencies')
            require(b'OPD2513LOG01' not in obj
                    and all('_' + name not in defined for name in REMOVED)
                    and all(defined.count('_' + name) == 1 for name in RETAINED), 'diagnostic symbol mismatch')
            code, _ = _run(location, [BIN/'llvm-objdump', '--disassemble', '--no-show-raw-insn', OBJECT.name])
            check_denials(code)
            relocations, _ = _run(location, [BIN/'llvm-objdump', '-r', OBJECT.name])
            check_routes(listing, relocations)
    require(source == _read(tree/SOURCE) and recipe == _read(tree/RECIPE), 'plus37 inputs changed')
    require(changed == _read(work/'trial'/SOURCE.name) and obj == _read(work/'trial'/OBJECT.name),
            'diagnostic output changed')
    result = dict(source_sha256=sha(changed), object_sha256=sha(obj), object_bytes=len(obj),
                  unchanged_compiler_warnings=len(warnings),
                  ram_routes=list(SITES), denied=list(DENIED), full_kernel_linked=False, boot_authorized=False,
                  device_tested=False, entire_image_read_only_verified=False)
    (work/'report.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--tree', required=True, type=Path)
    cli.add_argument('--out', required=True, type=Path)
    options = cli.parse_args()
    print(json.dumps(build(options.tree, options.out)))
