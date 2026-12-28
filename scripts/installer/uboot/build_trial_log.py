# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Separate, offline-only diagnostic build. Never substitute for a RAM-only trial."""
import os
import re
from pathlib import Path

import rehearse_ram_log as ram
from trial_log import binding, private, require, valid_token

HERE = Path(__file__).resolve().parent


def once(text, key, value):
    require(text.count(key) == 1, 'unexpected trial source')
    return text.replace(key, value)


def instrument(original, token):
    valid_token(token)
    text = ram.transform(original).decode()
    policy = (HERE/'IcelandTrialLog.h').read_text()
    recorder = (HERE/'IcelandTrialCapture.h').read_text()
    ident = 'static const uint8_t ice_log_token[16] = {' + ','.join(map(str, token)) + '};\n'
    text = once(text, ram.POLICY, ram.POLICY + policy)
    text = once(text, ram.GATE, ram.GATE.replace('ice_diag_command', 'ice_log_command'))
    text = once(text, 'upiu[1] = (dir == 2) ? 0x40 : 0;',
                'upiu[1] = (dir == 2) ? 0x40 : ((dir == 1) ? 0x20 : 0);')
    init = 'int\nopd_ufs_unixnu_init('
    text = once(text, init, ident + recorder + '\n' + init)
    start = text.index(init)
    end = text.index('void\nopd_ufs_unixnu_set_data_min_rel_lba(', start)
    block = text[start:end]
    text = once(text, block, once(block, '\topd_hw_release();', '''
    if (ok && !ice_log_checked) {
        ice_log_init_locked();
        ice_log_save_locked(1);
    }
    opd_hw_release();'''))
    start = text.index('int\nopd_ufs_unixnu_read(')
    block = text[start:text.index('\n}', start)]
    text = once(text, block, once(block, '\topd_hw_release();\n\treturn rc;',
                                  '\tif (!rc) ice_log_progress_locked(done);\n\topd_hw_release();\n\treturn rc;'))
    for i, hook in enumerate(('bsd_checkpoint', 'psci_reset_now', 'ufs_flush_panic',
                              'ufs_early_panic', 'ufs_panic_screen_flush'), 3):
        start = text.index('\nopd2513_'+hook+'(')
        block = text[start:text.index('\n}', start)]
        match, = re.findall(r'ice_diag_ram\([^;]+;', block)
        text = once(text, block, once(block, match, match + '\n\tice_log_event('+str(i)+');'))
    require(text.count('opd_ufs_scsi(') == 10 and text.count('ice_log_event(') == 6
            and not any(name in text for name in ram.REMOVED), 'unexpected hardware access')
    return text.encode()


def compile_unit(tree, work, folder):
    """Cross-compile only. A local backup does not authorize a device launch."""
    private(work)
    token = binding(folder)
    require(tree.is_absolute() and tree.resolve(strict=True) == tree and not work.is_relative_to(tree)
            and not work.is_relative_to(folder) and not any(c in str(tree)+str(work) for c in '\n\r,'),
            'use separate private output')
    original = ram._read(tree/ram.SOURCE)
    recipe = ram._read(tree/ram.RECIPE)
    args = ram.arguments(tree, recipe.replace(os.fsencode(tree), b'TREE'))
    source = instrument(original, token)
    work.mkdir(mode=0o700)
    for label, data in (('ram', ram.transform(original)), ('capture', source)):
        root = work/label
        root.mkdir(mode=0o700)
        (root/ram.SOURCE.name).write_bytes(data)
        _, diag = ram._run(root, args)
        warnings = sorted(x.split('warning: ', 1)[1] for x in diag.splitlines() if 'warning: ' in x)
        code = ram._read(root/ram.OBJECT.name)
        require(code.startswith(ram.ARM64E), 'expected arm64e object')
        listing, _ = ram._run(root, [ram.BIN/'nm', '-m', ram.OBJECT.name])
        names = [x.split()[-1] for x in listing.splitlines() if '(undefined)' not in x]
        exports = sorted(x.split()[-1] for x in listing.splitlines() if ') external ' in x)
        imports = sorted(x.split()[-1] for x in listing.splitlines() if '(undefined)' in x)
        if label == 'ram':
            reference = exports, imports, warnings
            require('_ice_log_command' not in names, 'modified RAM control')
        else:
            require(reference == (exports, imports, warnings), 'unexpected ABI or diagnostics')
            require(all(names.count('_'+n) == 1 for n in ram.RETAINED +
                        ('ice_log_command', 'ice_log_save_locked', 'ice_log_event'))
                    and not any('_'+n in names for n in ram.REMOVED), 'unexpected diagnostic symbols')
            asm, _ = ram._run(root, [ram.BIN/'llvm-objdump', '--disassemble', '--no-show-raw-insn', ram.OBJECT.name])
            ram.check_denials(asm)
            require(ram._read(root/ram.SOURCE.name) == source and token == binding(folder),
                    'diagnostic inputs changed')
    return dict(diagnostic_object=ram.sha(code), authorized=False, board_tested=False, ram_only=False)
