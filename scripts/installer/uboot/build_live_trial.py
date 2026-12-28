# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline cross-link of a disposable, bounded Data/VM trial.

This distinct profile accepts RAM writes only. It cannot install, boot,
issue UFS writes or replay a journal on hardware. Keep the pinned immutable
profile and its default refusal to accept writes separate.
"""
from pathlib import Path
import shutil
import tempfile

import rehearse_frozen_boot as boot

HERE = Path(__file__).resolve().parent
require, once, mounts = boot.require, boot.once, boot.mounts
PROVIDERS = ('iceland_trial_ready', 'iceland_trial_transfer', 'iceland_trial_barrier')


def bridge(src):
    # Split the locked body to use the same verifier once per UFS call.
    # The unlocked reader for initial audit continues to take the lock.
    start = src.index('static int frozenRead(')
    end = src.index('static void frozenRejectWrite()', start)
    body = once(src[start:end], 'static int frozenRead(', 'static int frozenReadLocked(')
    for operation in ('lock','unlock'):
        body = once(body, '    iceland_ufs_io_'+operation+'();\n', '')
    src = src[:start]+body+'''static int frozenRead(uint64_t block, uint32_t count, void *dst) {
    iceland_ufs_io_lock();
    const int result = frozenReadLocked(block,count,dst);
    iceland_ufs_io_unlock();
    return result;
}

static bool trialRoleLocked(uint32_t role);

'''+src[end:]
    return once(src, '        if (ok && kind == Request::Manifest) {',
                '        if (ok && kind == Request::Role) ok = trialRoleLocked(role);\n'
                '        if (ok && kind == Request::Manifest) {')


def trace_storage(src):
    """Report only the RAM trial's synchronous pre-mount work, outside I/O locks."""
    for marker, message in (
        ('    IOService *ram = iceland_create_ram_block(this);', 'creating trial disk'),
        ('    if (!g_system.resume(', 'checking disk layout'),
        ('    const auto verdict = iceland_audit::check(', 'checking volume contents'),
    ):
        src = once(src, marker, '    IOLog("IcelandUfs: ' + message + '\\n");\n' + marker)
    src = once(src, '    void *pool = verdict ==',
               '    IOLog("IcelandUfs: volume check returned %u\\n", unsigned(verdict));\n'
               '    void *pool = verdict ==')
    src = once(src, '    if (!ready) {\n        if (pool)',
               '    IOLog("IcelandUfs: RAM pool %u, binding %u\\n", unsigned(pool != nullptr), unsigned(ready));\n'
               '    if (!ready) {\n        if (pool)')
    src = once(src, '    registerService();\n    return true;',
               '    IOLog("IcelandUfs: trial disk ready\\n");\n    registerService();\n    return true;')
    # Count pages returned to the verifier. These are neither physical bus
    # traffic nor a percentage of the sparse logical disk. Never log an LBA.
    src = once(src, '    struct Reader {\n        bool read(uint64_t block,',
               '    struct Reader {\n        uint64_t pages = 0;\n        bool read(uint64_t block,')
    return once(src, '            return native_ufs_store_read(block, count, dst) != 0;', r'''            if (!native_ufs_store_read(block, count, dst)) {
                IOLog("IcelandUfs: audit read failed\n");
                return false;
            }
            const uint64_t previous = pages;
            pages += count;
            if ((previous >> 18) != (pages >> 18))
                IOLog("IcelandUfs: audit read %u GiB\n", unsigned(pages >> 18));
            return true;''')


def prepare(pkg, *, journal=False):
    # Only called after boot.prepare has verified both signed envelopes.
    for name in ('IcelandTrialDisk.h', 'IcelandLiveView.h', 'IcelandPageDelta.h', 'IcelandTrialDriver.h'):
        shutil.copyfile(HERE/name, pkg/name)
    header = pkg/'IcelandFrozenDriver.h'
    header.write_text(bridge(header.read_text()))
    system = pkg/'IcelandSystemDisk.h'
    with system.open('a') as f:
        f.write('''
extern "C" int iceland_trial_ready(uint64_t);
extern "C" int iceland_trial_transfer(uint64_t, uint64_t, uint64_t, bool, void *);
extern "C" int iceland_trial_barrier(uint64_t);
''')
    driver = pkg/'IcelandSourceStorage.cpp'
    src = once(driver.read_text(), '#include "IcelandImport.h"',
               '#include "IcelandImport.h"\n#include "IcelandTrialDriver.h"')
    # Allocate before taking the storage lock. Retain the private pool for
    # this one boot, just like the verified reader's proof and scratch.
    src = once(src, '    iceland_ufs_io_lock();\n    const bool ready = verdict ==',
               '    void *pool = verdict == iceland_audit::Result::Complete ? IOMallocZero(trialBytes) : nullptr;\n'
               '    iceland_ufs_io_lock();\n    const bool ready = pool && verdict ==')
    src = once(src, '&& frozen.publish(registryID, snapshot);',
               '&&\n                       trialAttach(overlay,snapshot,pool) && frozen.publish(registryID,snapshot);')
    src = once(src, '    if (!ready) {\n        g_system.ready = false;',
               '    if (!ready) {\n        if (pool) IOFree(pool,trialBytes);\n        g_system.ready = false;')
    src = once(src, '    (void)registryID;\n    frozen.revoke();',
               '    (void)registryID;\n    trialReject();')
    require('opd_ufs_unixnu_write(' not in src and 'opd_ufs_unixnu_sync(' not in src and
            src.count('frozenRejectWrite(); return 0;') == 2, 'changed lower write policy')
    src = trace_storage(src)
    if journal:
        import build_trial_log
        src = build_trial_log.storage_stages(src)
    driver.write_text(src)
    script = pkg/'build-iceland-source-storage.py'
    code = once(script.read_text(), 'def stage_system_disk(source, out):',
                (HERE/'trial_block.py').read_text()+'\n\ndef stage_system_disk(source, out):')
    code = once(code, "    result = out / 'NativeRamBlock.cpp'",
                "    code = trial_block(code)\n    result = out / 'NativeRamBlock.cpp'")
    script.write_text(code)


def prepare_indexed(pkg, installed, reference, raw, proof):
    """Specialize only the staged RAM driver, after an exhaustive offline audit."""
    store = boot.fs.store
    pin, _ = boot.verify(raw, proof)
    driver = pkg/'IcelandSourceStorage.cpp'
    header = pkg/'IcelandFrozenDriver.h'
    src = driver.read_text()
    require(src.count('verdict == iceland_audit::Result::Complete') == 2 and
            src.count('trialAttach(overlay,snapshot,pool) && frozen.publish(registryID,snapshot)') == 1 and
            'opd_ufs_unixnu_read(' not in src, 'expected signed volatile driver')
    with store._source(installed, store.STORE_BYTES), tempfile.TemporaryDirectory(dir=pkg) as tmp:
        mapping = Path(tmp)/'checked.map'
        mapping.write_bytes(raw)
        require(boot.validate(installed, reference, raw, proof, mapping) == pin, 'offline audit mismatch')
    shutil.copyfile(HERE/'IcelandIndexedBoot.h', pkg/'IcelandIndexedBoot.h')
    src = once(src, '#include "IcelandBootAudit.h"', '#include "IcelandIndexedBoot.h"')
    src = once(src, 'checking volume contents', 'checking indexed checkpoint')
    src = once(src, 'iceland_audit::check(', 'iceland_audit::indexed(')
    src = once(src, 'iceland_audit::kScratch, &snapshot);',
               'iceland_audit::kScratch, &snapshot, frozenContainer, frozenXid);')
    src = src.replace('verdict == iceland_audit::Result::Complete',
                      'verdict == iceland_audit::Result::Indexed')
    header.write_text(once(header.read_text(), 'frozen.read(io,', 'frozen.readIndexed(io,'))
    driver.write_text(src)


def pair(tree, work, mapping, pin, proof):
    archive = work/'StorageAudit.a'
    boot.build.build(tree, mapping, pin.hex(), archive, frozen=proof, volatile_trial=True)
    trial = work/'trial'
    obj = mounts._link(trial, 'volatile.o', 'chain.o', '-force_load', archive)
    boot.check_pins(obj, boot.build.read_map(mapping, pin.hex()), proof)
    lines = mounts._symbols(trial, 'volatile.o')
    role = 'iceland_verified_apfs_role'
    missing = tuple(symbol for symbol in mounts.UNRESOLVED if symbol != role)
    symbols = mounts._check_symbols(lines, missing, mounts.PAIRED + (role,) + PROVIDERS)
    boot.build.check_symbols('\n'.join(symbols))
    require('_verified_volume_query' not in symbols and b'OPD2513 volatile APFS trial' in obj,
            'wrong role or disk profile')


def rehearse(tree, reference, installed, raw, proof, *, mount_timeout=False):
    """Build in private scratch only after full physical and logical audit."""
    tree = Path(tree).resolve(strict=True)
    temp = Path(tempfile.gettempdir()).resolve()
    require(not temp.is_relative_to(tree) and not any((p/'.git').exists() for p in (temp,*temp.parents)),
            'choose a private directory outside Git')
    boot.verify(raw, proof)
    store = boot.fs.store
    with store._source(installed, store.STORE_BYTES) as (fd, original), tempfile.TemporaryDirectory(dir=temp) as d:
        work = Path(d)
        mapping = work/'checked.map'
        mapping.write_bytes(raw)
        pin = boot.validate(installed, reference, raw, proof, mapping)
        store._stable(fd, installed, original)
        warnings = mounts.compile_chain(tree, work, mount_timeout=mount_timeout)
        pair(tree, work, mapping, pin, proof)
        timer_warnings = 0
        if mount_timeout:
            import trial_timeout
            timer_warnings = trial_timeout.link(tree, work)
        store._stable(fd, installed, original)
    return dict(volatile_only=True, physical_writes=False, boot_authorized=False,
                mount_timeout_seconds=900 if mount_timeout else 0, timer_warnings=timer_warnings,
                xnu_partial_linked=True, device_tested=False, baseline_warnings=warnings, new_warnings=0)
