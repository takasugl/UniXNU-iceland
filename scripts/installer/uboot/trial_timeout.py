# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Optional, one-shot mount deadline for the disposable OPD2513 RAM profile.

This compile-only path presupposes a functioning thread-call scheduler and a
paired RAM-only diagnostic reset routine. It cannot detect an early hard lock
or prove that login succeeded. Never install the timed kernel as a boot slot.
"""
from collections import Counter
import hashlib
import subprocess

import rehearse_xnu_mounts as mounts

# Exact post-transformation inputs. Only splice the three reviewed call sites.
PINS = {
    'bsd_init.c': 'ebc5bb77855c5d2b87b02f63a125229f65d9302fb00d6197d653f8ee33caac2b',
    'kern_exec.c': '18168ec3b3321b71d2bb2d6f9fb252af3b36e759cefcab50dac021a58c09c51f',
    'IOKitBSDInit.cpp': '5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd',
}
HOOKS = ('iceland_trial_mount_begin', 'iceland_trial_mount_done')
IMPORTS = ('thread_call_allocate_with_options', 'thread_call_enter_delayed', 'thread_call_cancel_wait',
           'thread_call_free', 'clock_interval_to_deadline', 'opd2513_psci_reset_now')

CALLBACK = r"""
extern void opd2513_psci_reset_now(const char *);
int iceland_trial_mount_begin(void);
int iceland_trial_mount_done(void);

enum ice_phase { ICE_NEW, ICE_STARTING, ICE_WAITING, ICE_DONE, ICE_EXPIRED, ICE_FAILED };
static unsigned ice_state;
static thread_call_t ice_timer;

static int ice_claim(unsigned from, unsigned to)
{
    return __atomic_compare_exchange_n(&ice_state, &from, to, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

static void ice_expire(thread_call_param_t first, thread_call_param_t second)
{
    (void)first;
    (void)second;
    if (ice_claim(ICE_WAITING, ICE_EXPIRED)) {
        opd2513_psci_reset_now("iceland-mount-timeout");
    }
}

int iceland_trial_mount_begin(void)
{
    if (!ice_claim(ICE_NEW, ICE_STARTING)) return 0;
    ice_timer = thread_call_allocate_with_options(ice_expire, NULL, THREAD_CALL_PRIORITY_KERNEL,
                                                 THREAD_CALL_OPTIONS_ONCE);
    if (!ice_timer) {
        (void)ice_claim(ICE_STARTING, ICE_FAILED);
        return 0;
    }
    uint64_t deadline = 0;
    clock_interval_to_deadline(900, NSEC_PER_SEC, &deadline);
    // The sole caller runs before VFS setup. No finish call can occur until
    // the same boot reaches load_init_program. Retries never extend the timer.
    if (!ice_claim(ICE_STARTING, ICE_WAITING)) return 0;
    if (thread_call_enter_delayed(ice_timer, deadline)) {
        if (ice_claim(ICE_WAITING, ICE_FAILED)) {
            (void)thread_call_cancel_wait(ice_timer);
            (void)thread_call_free(ice_timer);
        }
        return 0;
    }
    return 1;
}

int iceland_trial_mount_done(void)
{
    // Disarm first. A concurrently dispatched callback must lose the claim
    // before we drain its queue and release the dynamic thread call.
    if (!ice_claim(ICE_WAITING, ICE_DONE)) return 0;
    (void)thread_call_cancel_wait(ice_timer);
    return thread_call_free(ice_timer) != 0;
}
"""


def instrument(name, data):
    if hashlib.sha256(data).hexdigest() != PINS.get(name):
        raise ValueError('unexpected timed mount input')
    if name == 'bsd_init.c':
        target = b'\tvfsinit();'
        code = (b'\textern int iceland_trial_mount_begin(void);\n'
                b'\tif (!iceland_trial_mount_begin()) panic("RAM trial could not arm mount deadline");\n'
                b'\tprintf("[Iceland] Waiting for verified system volumes (900s)\\n");\n' + target)
    elif name == 'kern_exec.c':
        target = b'\tif (data_error) panic("offline scratch Data mount failed: %d", data_error);'
        code = (target + b'\n\textern int iceland_trial_mount_done(void);\n'
                b'\tif (!iceland_trial_mount_done()) panic("RAM trial mount deadline expired");\n'
                b'\tprintf("[Iceland] Owner mounts complete, deadline cancelled\\n");')
    else:
        # The normal recovery path can write NVRAM or wait on its provider.
        # A timed RAM trial leaves that state alone while waiting for IOMedia.
        target = (b"\t\t\t// The disk isn't found - have the user pick from System Recovery.\n"
                  b'\t\t\t(void)IOSetRecoveryBoot(BSD_BOOTFAIL_MEDIA_MISSING, NULL, true);')
        code = b'\t\t\tif (!service) IOLog("[Iceland] Still waiting for root media\\n");'
    if data.count(target) != 1:
        raise ValueError('mount point not unique')
    return data.replace(target,code)


def diagnostics(log):
    """Only the two known search paths in the reviewed XNU SDK may be absent."""
    sdk = '/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.5.sdk'
    paths = ('/usr/local/include/iBoot',
             '//System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders/AppleFeatures')
    known = {f"clang: warning: no such include directory: '{sdk}{p}' [-Wmissing-include-dirs]" for p in paths}
    lines = log.splitlines()
    if len(set(lines)) != len(lines) or not set(lines) <= known:
        raise ValueError('unexpected mount timer compiler diagnostic')
    return len(lines)


def preserved(root, timer, combined):
    """ld -r normally localises private externs needed by the final kernel."""
    def definitions(table):
        return Counter((line.split()[-1], ' private external ' in line) for line in table.splitlines()
                       if ' external ' in line and '(undefined)' not in line)
    expected = definitions(root) + definitions(timer)
    if not expected or expected != definitions(combined):
        raise ValueError('timed root changed external definitions')


def link(tree, work):
    """Link after the unchanged storage archive and mount chain checks."""
    folder = work/'trial'
    timer = folder/'IcelandMountTimer.c'
    unit = 'IcelandMountTimer.o'
    with timer.open('x') as out:
        out.write('#include <kern/clock.h>\n#include <kern/thread_call.h>\n' + CALLBACK)
    recipe = mounts.RECIPES[mounts.ROOT]
    args = mounts._arguments(tree, mounts._input(tree,recipe), folder, True, mounts.ROOT)
    args[args.index(mounts.ROOT.name)] = timer.name
    args[args.index(recipe.stem)] = unit
    compiler = subprocess.run(args, check=True, stderr=subprocess.PIPE, text=True, **mounts._settings(folder))
    warnings = diagnostics(compiler.stderr)
    mounts._object(folder,unit)
    syms = mounts._check_symbols(mounts._symbols(folder,unit), IMPORTS, HOOKS)
    allowed = {'_'+name for name in IMPORTS}
    extra = {name for name, rows in syms.items() if any('(undefined)' in r for r in rows)} - allowed
    if extra:
        raise ValueError('unexpected timer dependency: '+str(sorted(extra)))
    mounts._check_symbols(mounts._symbols(folder,'volatile.o'), HOOKS)
    root = recipe.stem
    mounts._link(folder, 'root-timed.o', '-keep_private_externs', root, unit)
    combined = mounts._symbols(folder, 'root-timed.o')
    mounts._check_symbols(combined, IMPORTS + mounts.ROOT_CALLS + mounts.ROOT_GUARD, mounts.ROOT_DEFS + HOOKS)
    preserved(mounts._symbols(folder, root), mounts._symbols(folder, unit), combined)
    mounts._link(folder,'timed.o','volatile.o',unit)
    mounts._check_symbols(mounts._symbols(folder,'timed.o'), IMPORTS, HOOKS + mounts.PAIRED)
    return warnings
