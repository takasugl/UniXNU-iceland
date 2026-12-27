# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a disposable, fully indexed read-only OPD2513 storage trial.

No writable mode or fallback. Both independent signed envelopes, the exact
checkpoint and an external anchor are mandatory. The temporary driver pins
the checked bytes at build time; this does not supply a device root of trust.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import tempfile
import uuid

import build_volume_audit as build
import frozen_store as fs
import rehearse_signed_boot as signed
import rehearse_xnu_mounts as mounts
import signed_map

HERE = Path(__file__).resolve().parent
require, once, omit = build.require, build.once, build.omit


Proof = fs.Proof


def verify(raw, proof):
    require(type(proof) is Proof, 'expected a signed frozen proof')
    s = proof.scope
    require(type(s) is signed.Scope and
            type(proof.anchor) is bytes and len(proof.anchor) == 395 and
            hashlib.sha256(proof.anchor).hexdigest() == s.anchor_sha256, 'wrong anchor')
    require(type(s.minimum_xid) is int and type(proof.xid) is int and
            0 < s.minimum_xid <= proof.xid < (1 << 64)-1, 'stale checkpoint')
    pin = signed_map.verify(raw, proof.manifest, proof.anchor, s.generation, s.container)
    index_pin = fs.verify(proof.index, proof.index_manifest, proof.anchor, s.generation,
                          s.container, proof.xid, pin)
    return pin, index_pin


def check_pins(data, raw, proof):
    for payload in (raw, proof.index):
        require(hashlib.sha384(payload).digest() in data and payload not in data,
                'missing measurement or oversized embedded table')


def packed(raw, proof):
    verify(raw, proof)
    seed = struct.pack('<8sIIQQ', b'DBRDISK1', 1, 4096, fs.store.DISK_BYTES, 0)
    # DarwinBoot requires exact consumption of the payload. With KeepPacked,
    # the one extent carries the proof, never pages of the mounted disk.
    size = 32 + len(raw) + len(proof.index)
    pad = -size % 4096
    outer = struct.pack('<8sIIQQQQ', b'DBRDISK1', 1, 4096, fs.store.DISK_BYTES, 1, 0, size+pad)
    return outer + seed + raw + proof.index + bytes(pad)


def prepare(pkg, raw, proof):
    map_pin, digest = verify(raw, proof)
    for name in ('IcelandFrozenStore.h', 'IcelandFrozenSession.h', 'IcelandFrozenDriver.h',
                 'IcelandFrozenPayload.h', 'IcelandImport.h'):
        shutil.copyfile(HERE/name, pkg/name)
    (pkg/'PrivateVolumeMap.h').write_text('static const uint8_t iceland_audit_pin[] = {'+
                                          ','.join(map(str, map_pin))+'};\n')
    with (pkg/'PrivateFrozen.h').open('x') as f:
        for name, data in (('frozenDigest', digest), ('frozenContainer', proof.scope.container.bytes)):
            f.write('static const uint8_t '+name+'[] = {'+','.join(map(str, data))+'};\n')
        f.write(f'static constexpr uint64_t frozenGeneration = {proof.scope.generation}ULL;\n')
        f.write(f'static constexpr uint64_t frozenXid = {proof.xid}ULL;\n')
        f.write(f'static constexpr size_t frozenSize = {len(proof.index)};\n')
        f.write(f'static constexpr size_t frozenMapSize = {len(raw)};\n')
        f.write('static uint8_t *frozenScratch;\nstatic const uint8_t *frozenTable, *iceland_audit_map;\n')
    with (pkg/'IcelandSystemDisk.h').open('a') as f:
        f.write('\nextern "C" int iceland_import_frozen_seed(const uint8_t *, uint64_t);\n')
        f.write('extern "C" void iceland_reject_frozen_write(void);\n')
    script = pkg/'build-iceland-source-storage.py'
    code = once(script.read_text(), '!iceland_system::emptySeed(memory, bytes)) return false;',
                '!iceland_import_frozen_seed(memory, bytes)) return false;\n'
                '  const uint64_t originalBytes = bytes;\n'
                '  uint8_t checkedSeed[32];\n'
                '  memcpy(checkedSeed, memory+48, sizeof(checkedSeed));\n'
                '  bytes = sizeof(checkedSeed);\n'
                '  if (!iceland_system::emptySeed(checkedSeed, bytes)) return false;\n'
                '  memory = checkedSeed;')
    code = once(code, 'if (buffer->getDirection() == kIODirectionOut) return kIOReturnNotWritable;',
                'if (buffer->getDirection() == kIODirectionOut) '
                '{ iceland_reject_frozen_write(); return kIOReturnNotWritable; }')
    code = once(code, "    result = out / 'NativeRamBlock.cpp'",
                "    code = code.replace('  uint32_t release = 0;',"
                " '  bytes = originalBytes;\\n  uint32_t release = 0;')\n"
                "    if code.count('bytes = originalBytes;') != 1: raise ValueError('wrong seed lifetime')\n"
                "    result = out / 'NativeRamBlock.cpp'")
    script.write_text(code)

    # Only transform the exact read-only, unprivileged storage trial. Remove
    # window-based callbacks entirely. Do not fall back to their decisions.
    driver = pkg/'IcelandSourceStorage.cpp'
    src = omit(driver.read_text(), 'static int verified_volume_query(', '} // namespace\n\nextern "C" {')
    src = once(src, '} // namespace\n\nextern "C" {',
               '} // namespace\n#include "IcelandFrozenDriver.h"\n#include "IcelandImport.h"\nextern "C" {')
    src = once(src, 'sizeof(iceland_audit_map)', 'frozenMapSize')
    src = omit(src, '/* --- Verified Root /', '/* --- Single, installed,')
    src = once(src, 'if (native_ufs_store_mode() != 2 ||\n        !g_system.open(',
               'if (native_ufs_store_mode() != 2 || !frozenOpen() ||\n        !g_system.open(')
    begin = src.index('    if (!dst || !g_system.permits(block, count, false))')
    end = src.index('\n}', begin)
    src = src[:begin]+'    return frozenRead(block, count, dst);'+src[end:]
    src = once(src, 'static iceland_media::Binding g_binding = {};\n', '')
    src = once(src, '&& g_binding.begin(registryID, snapshot);',
               '&& frozen.publish(registryID, snapshot);\n'
               '    if (!ready) frozen.revoke();')
    src = once(src, '    if (g_binding.stop(registryID))',
               '    (void)registryID;\n    frozen.revoke();\n   ')
    for name in ('request', 'observe'):
        src = once(src, 'g_binding.'+name+'(', 'frozen.'+name+'(')
    src = once(src, 'int native_ufs_store_sync(void) { return 0; }',
               'void iceland_reject_frozen_write(void) { frozenRejectWrite(); }\n'
               'int native_ufs_store_sync(void) { return 0; }')
    for name in ('write', 'write_cached'):
        pattern = 'int native_ufs_store_'+name+'(uint64_t, uint32_t, const void *) { '
        src = once(src, pattern+'return 0; }', pattern+'frozenRejectWrite(); return 0; }')
    require('opd_ufs_unixnu_read(' not in src and 'iceland_ufs_window_authenticates(' not in src
            and 'g_binding' not in src and 'verified_volume_query(' not in src and 'native_ufs_store_read(' in src,
            'unexpected alternative storage path')
    driver.write_text(src)


def validate(installed, reference, raw, proof, mapping):
    pin, _ = verify(raw, proof)
    s = proof.scope
    primary = fs.build(installed, pin, s.generation, s.container, proof.xid)
    require(primary == proof.index, 'different physical store')
    report = signed.audit.maps.verify_store(reference, mapping, pin.hex(), installed)
    require(report.get('matched') is True and report.get('boot_authorized') is False and
            report.get('map_sha384') == pin.hex(), 'inventory mismatch')
    import test_frozen_audit
    import test_frozen_boot
    test_frozen_boot.transport(raw, proof.index, packed(raw,proof))
    test_frozen_audit.run(installed, raw, proof.index, s.container, s.generation, proof.xid)
    return pin


def pair(tree, work, mapping, pin, proof):
    archive = work/'StorageAudit.a'
    build.build(tree, mapping, pin.hex(), archive, frozen=proof)
    trial = work/'trial'
    obj = mounts._link(trial, 'frozen.o', 'chain.o', '-force_load', archive)
    check_pins(obj, build.read_map(mapping, pin.hex()), proof)
    lines = mounts._symbols(trial, 'frozen.o')
    role = 'iceland_verified_apfs_role'
    missing = tuple(symbol for symbol in mounts.UNRESOLVED if symbol != role)
    symbols = mounts._check_symbols(lines, missing, mounts.PAIRED + (role,))
    build.check_symbols('\n'.join(symbols))
    require('_verified_volume_query' not in symbols, 'legacy volume authorization')


def rehearse(tree, reference, installed, raw, proof, baseline=None):
    tree = Path(tree).resolve(strict=True)
    temp = Path(tempfile.gettempdir()).resolve()
    require(not temp.is_relative_to(tree) and not any((p/'.git').exists() for p in (temp,*temp.parents)),
            'choose a private directory outside Git')
    verify(raw, proof)
    with fs.store._source(installed, fs.store.STORE_BYTES) as (fd, original), \
            tempfile.TemporaryDirectory(dir=temp) as tmp:
        work = Path(tmp)
        mapping = work/'checked.map'
        mapping.write_bytes(raw)
        pin = validate(installed, reference, raw, proof, mapping)
        fs.store._stable(fd, installed, original)
        warnings = mounts.compile_chain(tree, work)
        pair(tree, work, mapping, pin, proof)
        result = dict(full_kernel_linked=False)
        if baseline is not None:
            from link_frozen_kernel import link
            result = link(tree, work, baseline)
        fs.store._stable(fd, installed, original)
    return dict(result, frozen_read_only=True, live_store_checked=True, role_provider_linked=True,
                xnu_partial_linked=True, boot_authorized=False,
                device_tested=False, baseline_warnings=warnings, new_warnings=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('tree','reference','installed','mapping','manifest','anchor','index','index-manifest'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--anchor-sha256', required=True)
    parser.add_argument('--generation', type=int, required=True)
    parser.add_argument('--container', type=uuid.UUID, required=True)
    parser.add_argument('--xid', type=int, required=True)
    for name in ('kernel','objects','libraries'):
        parser.add_argument('--'+name+'-sha256')
    args = parser.parse_args()
    pins = (args.kernel_sha256, args.objects_sha256, args.libraries_sha256)
    baseline = None
    if any(pin is not None for pin in pins):
        from link_frozen_kernel import Baseline
        if not all(pin and len(pin) == 64 and not set(pin)-set('0123456789abcdef') for pin in pins):
            parser.error('supply all three lowercase baseline SHA-256 digests together')
        baseline = Baseline(*pins)
    scope = signed.Scope(args.anchor_sha256, args.generation, args.container, args.xid)
    raw = signed.bounded(args.mapping, 272, signed_map.MAX_MAP)
    index = signed.bounded(args.index, 224, fs.MAX_INDEX)
    def envelope(path, data):
        size = 544+32*((len(data)+4095)//4096)
        return signed.bounded(path, size, size)
    proof = Proof(scope, signed.bounded(args.anchor, 395, 395), envelope(args.manifest, raw),
                  index, envelope(args.index_manifest,index), args.xid)
    print(json.dumps(rehearse(args.tree, args.reference, args.installed, raw, proof, baseline)))


if __name__ == '__main__':
    main()
