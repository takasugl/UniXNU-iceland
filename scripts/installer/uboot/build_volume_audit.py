#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Cross-compile an offline read-only storage audit in a new private folder.

Uses a locally trusted, prepared plus37 XNU build tree and the board Git
history. Does not build a boot package, change credentials or grant mount
authority. The generated object embeds a per-install map. Keep it private.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[2]
BASE = '03baf81bbb45e96535811f24413c8c94cf492879'
PINS = {
    'IcelandSourceStorage.cpp': '12c976b6c2c9525f9a0a5ff2e49f33945c32dcf6ca9ad82759096efa01dacf88',
    'build-iceland-source-storage.py': 'be8f675171d816da32371e4aa3e06eb05b5f757cc42368c325365577cc41f19c',
    'IcelandUfs.cpp': '268e1f03b9b323c9485825c1e66117e4fffcad33b6d9a6c22517d25ca97f2b74',
    'IcelandUfsApi.h': '34feddaa50ad476bdac4cf9d9bf8840663ce5e37877683fa2d5a0ba3d0b7b50c',
}
HEADERS = ('IcelandSystemDisk.h', 'IcelandVolumeMap.h', 'IcelandVolumeVerifier.h',
           'IcelandCheckpoint.h', 'IcelandBootAudit.h', 'IcelandTransition.h',
           'IcelandBinding.h', 'IcelandMediaScan.h')
RECORD = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'

CHECK = r'''    SHA384_CTX stateStorage{};
    const iceland_volume::Sha384Stream sha{
        &stateStorage,
        [](void *ctx) { SHA384_Init(static_cast<SHA384_CTX *>(ctx)); return true; },
        [](void *ctx, const uint8_t *p, size_t n) {
            SHA384_Update(static_cast<SHA384_CTX *>(ctx), p, n);
            return true;
        },
        [](void *ctx, uint8_t *digest) {
            SHA384_Final(digest, static_cast<SHA384_CTX *>(ctx));
            return true;
        }
    };
    iceland_volume::Snapshot snapshot{};
    const auto verdict = iceland_audit::check(g_system, overlay, io, iceland_audit_map,
        sizeof(iceland_audit_map), iceland_audit_pin, sha, scratch, iceland_audit::kScratch, &snapshot);
    iceland_ufs_io_lock();
    const bool ready = verdict == iceland_audit::Result::Complete && g_binding.begin(registryID, snapshot);
    if (ready) __atomic_store_n(&g_observable, true, __ATOMIC_RELEASE);
    iceland_ufs_io_unlock();
    if (!ready) {
        g_system.ready = false;
        IOLog("IcelandUfs: volume audit rejected at stage %u\n", unsigned(verdict));
        return false;
    }
    // This publishes only the immutable audit identity. APFS has yet to
    // discover the four volumes. There is no write enable or grant here.
    return true;
}

void iceland_forget_media(uint64_t registryID)
{
    iceland_ufs_io_lock();
    if (g_binding.stop(registryID)) __atomic_store_n(&g_observable, false, __ATOMIC_RELEASE);
    iceland_ufs_io_unlock();
}

int iceland_observed_apfs_role(dev_t root, dev_t target, const char *uuid, uint32_t role)
{
    if (!__atomic_load_n(&g_observable, __ATOMIC_ACQUIRE)) return 0;
    uint64_t provider = 0;
    iceland_volume::Snapshot snapshot{};
    iceland_ufs_io_lock();
    const bool started = g_binding.request(provider, snapshot);
    iceland_ufs_io_unlock();
    if (!started) return 0;
    iceland_media::Media media[4]{};
    const bool complete = iceland_media::scan(provider, snapshot, media);
    // stop() during scan retires the observation before it can be used.
    iceland_ufs_io_lock();
    const bool observed = g_binding.observe(provider, snapshot, complete, media,
        static_cast<uint32_t>(root), static_cast<uint32_t>(target), uuid, role);
    iceland_ufs_io_unlock();
    return observed ? 1 : 0;
}

int native_ufs_store_write(uint64_t, uint32_t, const void *) { return 0; }
int native_ufs_store_write_cached(uint64_t, uint32_t, const void *) { return 0; }
int native_ufs_store_sync(void) { return 0; }

'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def once(text, before, after):
    require(text.count(before) == 1, 'unexpected storage source revision')
    return text.replace(before, after)


def omit(text, first, limit):
    require(text.count(first) == text.count(limit) == 1, 'unexpected storage source range')
    start = text.index(first)
    return text[:start] + text[text.index(limit, start):]


def check_symbols(output):
    # nm -j on the entire archive, including definitions and late classes.
    # Deny new hardware entry points until their side effects are reviewed.
    names = {name.strip() for name in output.splitlines()}
    hardware = {n for n in names if n.startswith(('_opd_', '_opd2513_'))}
    require(hardware == {'_opd_ufs_unixnu_init', '_opd_ufs_unixnu_read', '_opd_ufs_unixnu_gpt_check'}
            and '_iceland_create_ufs_window' not in names, 'read-only archive check failed')


def trim_window(path):
    # The RAM factory and legacy verification API share a translation unit
    # with a different device. Never instantiate that device in this trial.
    src = omit(path.read_text(), 'extern "C" IOService *iceland_create_ufs_window(',
               'extern "C" int iceland_ufs_window_authenticates(')
    src = once(src, 'if (!spec || !spec->size_bytes', 'if (!spec || spec->writable || !spec->size_bytes')
    src = once(src, '*value = !spec_.writable;', '*value = true;')
    src = omit(src, '        if (spec_.writable) {', '        return kIOReturnSuccess;\n    }\n    IOReturn doSynchronize(')
    src = once(src, '    const bool isWrite = (dir == kIODirectionOut);\n'
                    '    if (dir != kIODirectionIn && !(isWrite && spec_.writable)) {',
               '    if (dir != kIODirectionIn) {')
    src = omit(src, '        if (isWrite) {', '        } else {\n            if (opd_ufs_unixnu_read(')
    src = once(src, '        } else {\n            if (opd_ufs_unixnu_read(',
               '        {\n            if (opd_ufs_unixnu_read(')
    path.write_text(src)


def read_map(path, digest):
    require(re.fullmatch('[0-9a-f]{96}', digest), 'expected a separate SHA-384 pin')
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
            272 <= meta.st_size <= 240 + (32 << 20), 'expected a private regular map')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(os.path.samestat(meta, os.fstat(fd)), 'map changed before opening')
        raw = os.pread(fd, meta.st_size + 1, 0)
        require(len(raw) == meta.st_size and raw[:8] == b'ICEMAP01' and
                hashlib.sha384(raw).hexdigest() == digest, 'map format or pin mismatch')
        return raw
    finally:
        os.close(fd)


def stage(root, raw, pin):
    require(hashlib.sha384(raw).hexdigest() == pin and raw.startswith(b'ICEMAP01'), 'map pin mismatch')
    board = root / 'board'
    pkg = board / 'package'
    pkg.mkdir(parents=True)
    for name in [*('package/' + n for n in PINS), 'patches/xnu-12377/series']:
        path = board / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(subprocess.check_output(['git', '--no-replace-objects', 'show', BASE + ':' + name],
                                                 cwd=BOARD))
    subprocess.run(['git', 'apply', '--whitespace=error', HERE / 'system-disk.patch'], check=True, cwd=board)
    for name, digest in PINS.items():
        require(hashlib.sha256((pkg / name).read_bytes()).hexdigest() == digest, 'wrong patched storage source')
    trim_window(pkg / 'IcelandUfs.cpp')
    for name in HEADERS:
        shutil.copyfile(HERE / name, pkg / name)
    system = pkg / 'IcelandSystemDisk.h'
    system.write_text(once(system.read_text(), 'unsigned, uint8_t *);',
                           'unsigned, uint8_t *, uint64_t);\nextern "C" void iceland_forget_media(uint64_t);'))
    # Generate only in this expendable build directory. Avoid passing map
    # contents to the shell, compiler command line, log or source checkout.
    with (pkg / 'PrivateVolumeMap.h').open('x') as output:
        for symbol, data in (('pin', bytes.fromhex(pin)), ('map', raw)):
            output.write('static const uint8_t iceland_audit_' + symbol + '[] = {\n')
            for i in range(0, len(data), 32):
                output.write(','.join(map(str, data[i:i+32])) + ',\n')
            output.write('};\n')
    driver = pkg / 'IcelandSourceStorage.cpp'
    src = once(driver.read_text(), '#include "IcelandSystemDisk.h"',
               '#include "IcelandBootAudit.h"\n#include "IcelandMediaScan.h"\n#include "PrivateVolumeMap.h"')
    src = once(src, 'static iceland_system::Window g_system = {};',
               'static iceland_system::Window g_system = {};\nstatic iceland_media::Binding g_binding = {};\n'
               'static bool g_observable = false;')
    src = once(src, 'unsigned after, uint8_t *scratch)', 'unsigned after, uint8_t *scratch, uint64_t registryID)')
    # A standalone read-only verifier must not flush diagnostic records or
    # schedule a platform reset. Leave the normal boot driver unchanged.
    src = omit(src, 'static thread_call_t g_hb_call', 'static int verified_volume_query(')
    src = omit(src, '    /* Start periodic Core-5 Guardian', '    iceland_ufs_io_lock();\n    int ufs_rc')
    src = omit(src, '    iceland_ufs_io_lock();\n    opd2513_ufs_heartbeat_flush("xnu-storage-ready");',
               '    registerService();')
    begin = src.index('    iceland_ufs_io_lock();', src.index('if (!g_system.resume('))
    end = src.index('unsigned native_ufs_store_gpt_check(void)', begin)
    src = src[:begin] + CHECK + src[end:]
    require(all(n not in src for n in ('opd_ufs_enable_system_store(', 'opd_ufs_unixnu_write(',
                                         'opd_ufs_unixnu_sync(')), 'unsafe audit writer')
    driver.write_text(src)
    script = pkg / 'build-iceland-source-storage.py'
    code = once(script.read_text(), "    result = out / 'NativeRamBlock.cpp'", """    start = code.index('        // Direct and read-write: write back')
    code = code[:start] + code[code.index('        // Direct mode: the staging pool', start):]
    if 'writeBack = true;' in code or 'native_data_write_back = 1;' in code:
        raise SystemExit('Unexpected write cache in audit mode')
    for old, new in (
        ('native_data_persist_gpt_after, stage))', 'native_data_persist_gpt_after, stage, getRegistryEntryID()))'),
        ('void NativeRamBlock::stop(IOService *provider)\\n{',
         'void NativeRamBlock::stop(IOService *provider)\\n{\\n  iceland_forget_media(getRegistryEntryID());'),
        ('reportWriteProtection(bool *value) override { *value = false;',
         'reportWriteProtection(bool *value) override { *value = true;'),
        ('  const uint64_t bytes = count * 512;',
         '  if (buffer->getDirection() == kIODirectionOut) return kIOReturnNotWritable;\\n'
         '  const uint64_t bytes = count * 512;'),
        ('  attachStore();', '  static_assert(kStagePages == 32, "scratch mismatch");\\n  attachStore();'),
    ):
        if code.count(old) != 1:
            raise SystemExit('Unknown NativeRamBlock audit insertion point')
        code = code.replace(old, new)
    result = out / 'NativeRamBlock.cpp'""")
    script.write_text(code)
    return board


def build(tree, path, digest, output, *, frozen=None, volatile_trial=False, journal=False,
          indexed_store=None, reference=None):
    indexed = indexed_store is not None
    require(indexed == (reference is not None) and
            (not indexed or (volatile_trial is True and frozen is not None and
                             isinstance(indexed_store, Path) and isinstance(reference, Path))),
            'indexed trial requires a reference, private store and signed volatile profile')
    require(type(journal) is bool and (not journal or volatile_trial is True),
            'journal requires the volatile trial')
    require(type(volatile_trial) is bool and (not volatile_trial or frozen is not None),
            'volatile trial requires a frozen proof')
    raw = read_map(path, digest)
    parent = output.parent.resolve(strict=True)
    require(output.name not in ('', '.', '..', '.git') and not os.path.lexists(output)
            and not parent.stat().st_mode & 0o077 and not output.parent.is_symlink()
            and not any(os.path.lexists(p / '.git') for p in (parent, *parent.parents)),
            'choose a new destination in a private directory outside Git')
    with tempfile.TemporaryDirectory(dir=parent) as folder:
        root = Path(folder)
        board = stage(root, raw, digest)
        if frozen is not None:
            import rehearse_frozen_boot as trial_build
            trial_build.prepare(board / 'package', raw, frozen)
            if volatile_trial:
                import build_live_trial
                build_live_trial.prepare(board / 'package', journal=journal)
                if indexed:
                    build_live_trial.prepare_indexed(board / 'package', indexed_store, reference, raw, frozen)
        trial = root / 'trial'
        for name in ('refer', 'drivers', 'scripts', '.cache'):
            target = (tree / name).resolve(strict=True)
            trial.mkdir(exist_ok=True)
            (trial / name).symlink_to(target, target_is_directory=True)
        (trial / RECORD).parent.mkdir(parents=True)
        shutil.copyfile(tree / RECORD, trial / RECORD)
        env = {k: v for k, v in os.environ.items() if not k.startswith('UNIXNU_')}
        env.update(UNIXNU_XNU_ARCH='arm64e', UNIXNU_IOS_VERSION='27.0')
        subprocess.run(['python3', '-B', board / 'package/build-iceland-source-storage.py',
                        '--device', board, '--tree', trial], env=env, check=True, timeout=240, cwd=root,
                       stdout=subprocess.PIPE if volatile_trial else None)
        dest = trial / 'build/iceland-source-storage'
        unit = dest / 'IcelandSourceStorage.o'
        archive = dest / 'libIcelandSourceStorage.a'
        check_symbols(subprocess.check_output(['xcrun', 'nm', '-j', archive], text=True))
        require((b'checking indexed checkpoint' in archive.read_bytes()) == indexed,
                'mixed indexed and exhaustive profiles')
        require((b'_iceland_trial_stage' in archive.read_bytes()) == journal, 'mixed journal profile')
        if frozen is None:
            require(raw in unit.read_bytes() and raw in archive.read_bytes(), 'map not in compiled archive')
        else:
            for path in (unit, archive):
                trial_build.check_pins(path.read_bytes(), raw, frozen)
        require((b'OPD2513 volatile APFS trial' in archive.read_bytes()) == volatile_trial,
                'mixed volatile and read-only storage profiles')
        os.link(archive, output)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('tree', 'mapping', 'out'):
        parser.add_argument('--' + option, type=Path, required=True)
    parser.add_argument('--pin', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    print('Local audit archive SHA-256', build(args.tree, args.mapping, args.pin, args.out))
