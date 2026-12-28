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


CLOCK = r"""
static uint64_t ice_log_millis(void)
{
    uint64_t now, freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(now));
    static uint64_t start;
    if (!start) start = now;
    if (!freq || now < start) return 0;
    return ((now-start)/freq)*1000 + ((now-start)%freq)*1000/freq;
}
"""


def storage_stages(text):
    text = 'extern "C" void iceland_trial_stage(unsigned);\n' + text
    for n, marker in enumerate(('volume check returned', 'RAM pool %u', 'trial disk ready'), 8):
        line, = [s for s in text.splitlines() if 'IOLog("IcelandUfs: '+marker in s]
        text = once(text, line, line + f'\n    iceland_trial_stage({n});')
    return text


def mount_stages(name, data):
    """Applied only after trial_timeout.instrument validated its source pin."""
    text = data.decode()
    if name == 'bsd_init.c':
        points = ((3,'\textern int iceland_trial_mount_begin(void);'),
                  (11,'\t/* Mount the root file system. */'),
                  (12,'\t\tif (0 == (err = vfs_mountroot())) {'),
                  (13,'\t\t\tboot_progress_stage("vfs_mountroot mounted; authentication pending");'))
    elif name == 'kern_exec.c':
        # Report the pre-launchd boundary even on builds without memorystatus.
        points = ((14,'\tboot_progress_stage("Preboot mount enter");'),
                  (15,'#if CONFIG_MEMORYSTATUS\n\t(void) memorystatus_init_at_boot_snapshot();'))
    else:
        raise ValueError('unexpected journal source')
    for n, marker in points:
        indent = marker[:len(marker)-len(marker.lstrip())] or '\t'
        text = once(text, marker, indent+f'iceland_trial_stage({n});\n'+marker)
    return ('extern void iceland_trial_stage(unsigned);\n'+text).encode()


def trace_probes(data):
    """Trace the exact plus37 board entry separately from the IOBSD boundary."""
    require(ram.sha(data) == 'b29662cc26dc0296405f2695a19b4375652df98c8f68d8edea333b85f23f687a',
            'unknown board probe source')
    text = data.decode()
    entry = 'void native_legacy_display_late_probe(void) {'
    text = once(text, entry, entry+'\n    iceland_trial_stage(27);')
    probes = ('sheng_software_aes_probe', 'native_keystore_probe', 'minimal_appleacm_probe',
              'sheng_ethernet_probe', 'iceland_adreno840_probe', 'native_soft_gpu_probe',
              'iceland_hid_probe', 'iceland_touch_probe', 'iceland_usb_probe', 'iceland_audio_probe',
              'iceland_wifi_probe', 'iceland_bluetooth_probe', 'iceland_pogo_probe', 'iceland_power_probe',
              'iceland_video_probe', 'iceland_camera_init')
    markers = ['    '+name+'();' for name in probes]
    markers += ['    IOService *display = pendingLegacyDisplay;', ' '*28+'iceland_dp_init();']
    for n, line in enumerate(markers, 28):
        indent = line[:len(line)-len(line.lstrip())]
        text = once(text, line, indent+f'iceland_trial_stage({n});\n'+line)
    return ('extern "C" void iceland_trial_stage(unsigned);\n'+text).encode()


def trace_bsd_init(data):
    text = data.decode()
    for n, call in enumerate(('vfsinit', 'native_apfs_load_probe', 'native_mobile_graphics_load_probe',
                              'mbinit', 'socketinit', 'bsd_autoconf', 'net_init_run'), 16):
        marker = f'\t{call}();'
        before = 23 if call == 'net_init_run' else n
        after = '\n\ticeland_trial_stage(22);' if call == 'bsd_autoconf' else ''
        text = once(text, marker, f'\ticeland_trial_stage({before});\n'+marker+after)
    text = once(text, '\tkminit();', '\tkminit();\n\ticeland_trial_stage(24);')
    marker = '\tkern_return_t result = IOKitBSDInit();'
    text = once(text, marker, '\ticeland_trial_stage(25);\n'+marker+'\n\ticeland_trial_stage(26);')
    return text.encode()


# Accumulate raw ticks under the hardware lock. Per-command integer
# milliseconds would round most UFS completions to zero. Count successful
# reads only, including any link recovery before a successful retry.
READ_CLOCK = r"""
static uint64_t ice_command_ticks, ice_copy_ticks;
static inline uint64_t ice_read_clock(void)
{
    uint64_t now;
    // Darwin's assembler treats a semicolon as the start of a comment.
    __asm__ volatile("isb\n\tmrs %0, cntpct_el0" : "=r"(now) :: "memory");
    return now;
}
static uint64_t ice_read_ms(uint64_t ticks)
{
    uint64_t freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    return freq ? (ticks/freq)*1000 + (ticks%freq)*1000/freq : 0;
}
"""


def time_read(text):
    signature = 'static int\nopd_ufs_read10('
    start = text.index(signature)
    old = text[start:text.index('\n}',start)]
    command = '\tint r = opd_ufs_scsi(0, cdb, 10, 2, OPD_DMA_DATA_OFF, cnt * OPD_SECTOR_SIZE);'
    copy = ('\t\topd_io_copy_from(dst, (const volatile uint8_t *)(opd_dma_va + OPD_DMA_DATA_OFF), '
            'cnt * OPD_SECTOR_SIZE);')
    block = once(old, command, '\tuint64_t begin = ice_read_clock();\n'+command)
    block = once(block, copy, '\t\tuint64_t received = ice_read_clock();\n'+copy+
                 '\n\t\tuint64_t copied = ice_read_clock();'
                 '\n\t\tif (received >= begin && copied >= received) {'
                 '\n\t\t\tice_command_ticks += received - begin;'
                 '\n\t\t\tice_copy_ticks += copied - received;'
                 '\n\t\t}')
    return once(text, old, READ_CLOCK + block)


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
    text = time_read(text)
    text = once(text, init, ident + CLOCK + recorder + '\n' + init)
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


def compile_unit(tree, work, folder, *, dma=False, post_mount=False):
    """Cross-compile only. A local backup does not authorize a device launch."""
    require(type(dma) is bool, 'choose a DMA profile')
    require(type(post_mount) is bool and (not post_mount or dma), 'post-mount observation needs DMA trial')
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
    extra = {}
    if dma:
        import trial_dma
        source = trial_dma.driver(source)
        extra['pmap_object'] = trial_dma.compile_pmap(tree, work)
    if post_mount:
        source = once(source, b'void\nopd2513_psci_reset_now(', b'__attribute__((noinline)) void\nopd2513_psci_reset_now(')
        source += b"""
void iceland_trial_post_reset(void);
void iceland_trial_post_reset(void)
{
    opd2513_psci_reset_now("iceland-post-trial");
}
"""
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
        exports = sorted(x.split()[-1] for x in listing.splitlines() if ') external ' in x and '(undefined)' not in x)
        imports = sorted(x.split()[-1] for x in listing.splitlines() if '(undefined)' in x)
        if label == 'ram':
            if dma:
                require('_ml_io_map' in imports and '_ml_io_map_wcomb' not in imports, 'unexpected mapping imports')
                imports = sorted(imports + ['_ml_io_map_wcomb'])
            reference = exports, imports, warnings
            require('_ice_log_command' not in names, 'modified RAM control')
        else:
            if post_mount:
                require(exports.count('_iceland_trial_post_reset') == 1, 'missing post-mount reset')
                exports.remove('_iceland_trial_post_reset')
            require(exports.count('_iceland_trial_stage') == 1 and
                    reference == ([s for s in exports if s != '_iceland_trial_stage'], imports, warnings), 'unexpected ABI or diagnostics')
            require(all(names.count('_'+n) == 1 for n in ram.RETAINED +
                        ('ice_log_command', 'ice_log_save_locked', 'ice_log_event'))
                    and not any('_'+n in names for n in ram.REMOVED), 'unexpected diagnostic symbols')
            asm, _ = ram._run(root, [ram.BIN/'llvm-objdump', '--disassemble', '--no-show-raw-insn', ram.OBJECT.name])
            ram.check_denials(asm)
            require(ram._read(root/ram.SOURCE.name) == source and token == binding(folder),
                    'diagnostic inputs changed')
    return dict(diagnostic_object=ram.sha(code), authorized=False, board_tested=False, ram_only=False, **extra)
