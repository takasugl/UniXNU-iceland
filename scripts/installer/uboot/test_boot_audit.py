# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compile and run the same pre-publication storage checks against regular files."""
import argparse
import hashlib
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import build_volume_audit as build
import test_checkpoint as cp
import test_system_disk as disk
from test_checkpoint import maps, store, update

HERE = Path(__file__).resolve().parent


def binary(folder):
    path = Path(folder) / 'audit'
    libs = [] if sys.platform == 'darwin' else ['-lcrypto']
    subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2', '-Wall', '-Wextra',
                    '-Werror', '-fno-exceptions', '-fno-rtti', '-I', disk.CORE / 'drivers/RamBlock',
                    HERE / 'test_boot_audit.cpp', *libs, '-o', path], cwd=folder, check=True, timeout=60)
    return path


def invoke(test, installed, raw, pin, *, late=False, changes=None, fault=None):
    with store._source(installed, store.STORE_BYTES) as (fd, _):
        return invoke_open(test, fd, raw, pin, late=late, changes=changes, fault=fault)


def invoke_open(test, fd, raw, pin, *, late=False, changes=None, fault=None):
    mode = 'late' if late else 'read'
    packet = struct.pack('<48sI', pin, len(raw)) + raw
    if changes is not None:
        if late or not 0 < len(changes) <= 8192 or any(len(p) != 4096 for p in changes.values()):
            raise ValueError('unsupported change set')
        if fault not in (None, 'fail-payload', 'fail-bitmap', 'lost-data', 'crash'):
            raise ValueError('unexpected simulated fault')
        mode = fault or 'replay'
        packet += struct.pack('<I', len(changes)) + b''.join(
            struct.pack('<Q', i) + changes[i] for i in sorted(changes))
    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run([Path(test).resolve(), str(fd), mode], pass_fds=(fd,), input=packet,
                                cwd=work, stdout=subprocess.PIPE, timeout=600)
    return result.returncode, result.stdout.decode('ascii').strip()


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.root = Path(work.name)
        cls.test = binary(cls.root)

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        self.pages = cp.fixture()
        self.pages[400] = b't' * 4096
        self.data = maps.HEADER + b''.join(
            maps.entry(i, cp.VOLUMES[i], [(cp.VOLUMES[i], 1)] + ([(400, 2)] if i == 2 else []),
                       lambda page, count: b''.join(self.pages.get(at, store.ZERO)
                                                    for at in range(page, page+count))) for i in (0, 2))
        self.pin = hashlib.sha384(self.data).digest()

    def audit(self, expected, *, pin=None, late=False, stale=False, changes=None, fault=None):
        logical, installed = self.tmp / 'logical', self.tmp / 'store'
        fixture = disk.fixture()[32+4096:]
        with logical.open('xb') as handle:
            handle.truncate(store.DISK_BYTES)
            for n, page in enumerate([0, store.PAGES - 5, store.PAGES - 1, 256]):
                handle.seek(page * 4096)
                handle.write(fixture[n*4096:(n+1)*4096])
            for page, data in self.pages.items():
                handle.seek((update.FIRST + page)*4096)
                handle.write(data)
        store.build(logical, installed)
        if stale:
            # Simulate a physical page which is not visible in the bitmap.
            with installed.open('r+b') as handle:
                handle.seek(store.PAYLOAD_OFFSET+(update.FIRST+401)*4096)
                handle.write(b'z' * 4096)
        changes = None if changes is None else {update.FIRST+p: data for p, data in changes.items()}
        self.assertEqual(invoke(self.test, installed, self.data, pin or self.pin, late=late,
                                changes=changes, fault=fault),
                         (int(expected not in ('read-only audit complete', 'local recovery complete')), expected))

    def test_hole_hides_physical_residue(self):
        self.audit('read-only audit complete', stale=True)

    def test_bad_map_pin(self):
        self.audit('map', pin=bytes(48))

    def test_redirect_preboot_to_byte_identical_copy(self):
        self.pages[321] = self.pages[cp.VOLUMES[2]]
        leaf = self.pages[cp.LEAF]
        struct.pack_into('<Q', leaf, 4040 - 2*16 + 8, 321)
        cp.seal(leaf)
        self.audit('checkpoint-before')

    def test_preboot_file_changed(self):
        self.pages[400] = b'x' * 4096
        self.audit('contents')

    def test_late_checkpoint_read_failure(self):
        self.audit('checkpoint-after', late=True)

    def test_more_recent_data_checkpoint(self):
        self.pages.update(cp.fixture(xid=cp.XID+1, index=2))
        self.audit('read-only audit complete')

    def new_data(self):
        new = cp.fixture(cp.XID+3, index=6)
        new[300] = new.pop(cp.VOLUMES[1])
        struct.pack_into('<Q', new[cp.LEAF], 4040-16+8, 300)
        cp.seal(new[cp.LEAF])
        return {p: page for p, page in new.items() if self.pages.get(p) != page}

    def test_reopen_valid_changed_data(self):
        self.audit('read-only audit complete', changes=self.new_data())

    def test_reject_same_version_vm_header_change(self):
        changes = self.new_data()
        vm = self.pages[cp.VOLUMES[3]].copy()
        vm[320] ^= 1
        changes[cp.VOLUMES[3]] = cp.seal(vm)
        self.audit('volume', changes=changes)

    def test_durable_crash_matrix(self):
        changes = self.new_data()
        changes[500] = b'x' * 4096
        changes[33270] = b'y' * 4096
        self.audit('local recovery complete', changes=changes, fault='crash')

    def test_descriptor_wrap_without_allocations(self):
        self.pages.update(cp.fixture(index=95))
        new = cp.fixture(cp.XID+3, index=95)
        changes = {p: page for p, page in new.items() if self.pages.get(p) != page}
        self.audit('local recovery complete', changes=changes, fault='crash')

    def test_reject_changed_input_before_child(self):
        source = self.tmp / 'source'
        with source.open('xb') as f:
            f.truncate(store.STORE_BYTES)

        def replace(*args):
            source.rename(self.tmp / 'former')
            with source.open('xb') as f:
                f.truncate(store.STORE_BYTES)
            return {}

        with patch(__name__+'.checked_changes', side_effect=replace), \
                patch(__name__+'.invoke_open') as child:
            with self.assertRaisesRegex(ValueError, 'changed'):
                checked_trial(self.test, source, (None, None), None, None, self.data, self.pin.hex(), False)
            child.assert_not_called()

    def test_replay_refuses_reused_transaction(self):
        self.audit('transition', changes={300: bytes([1])+bytes(4095)})

    def test_interrupted_payload_discards_staged_state(self):
        self.audit('restored', changes={1: bytes([1])*4096, 2: bytes([2])*4096}, fault='fail-payload')

    def test_interrupted_bitmap_discards_staged_state(self):
        self.audit('restored', changes={1: bytes([1])*4096, 2: bytes([2])*4096}, fault='fail-bitmap')

    def test_changed_page_readback_rejects_lost_data(self):
        self.audit('readback', changes={1: bytes([1])*4096, 2: bytes([2])*4096}, fault='lost-data')

    def test_file_extent_recheck_precedes_replay(self):
        a, b = self.tmp / 'source', self.tmp / 'updated'
        for p in (a, b):
            with p.open('xb') as f:
                f.truncate(store.DISK_BYTES)
        with patch.object(store, 'verify'), patch.object(maps, 'inventory', return_value=(b'changed', {})), \
                patch.object(maps, 'verify_store'), patch(__name__+'.difference') as diff:
            with self.assertRaisesRegex(ValueError, 'allocation'):
                checked_changes(a, b, None, self.tmp, None, self.data, self.pin.hex())
            diff.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'independent'):
            checked_changes(a, a, None, self.tmp, None, self.data, self.pin.hex())

    def test_replay_refuses_rollback(self):
        self.pages.update(cp.fixture(cp.XID+3, index=6))
        old = cp.fixture()
        self.audit('transition', changes={
            p: page for p, page in old.items() if self.pages.get(p) != page})

    def test_replay_refuses_replaced_container(self):
        new = cp.fixture(cp.XID+3, index=6)
        for n in (0, cp.DESC+7):
            new[n][72] ^= 1
            cp.seal(new[n])
        self.audit('transition', changes={
            p: page for p, page in new.items() if self.pages.get(p) != page})

    def test_replay_rejects_protected_hole(self):
        self.audit('protected write', changes={401: b't' * 4096})

    def test_replay_rejects_protected_page(self):
        self.audit('protected write', changes={400: bytes(4096)})

    def test_replay_denies_metadata_redirection(self):
        leaf = self.pages[cp.LEAF].copy()
        struct.pack_into('<Q', leaf, 4040 - 2*16 + 8, 321)
        self.audit('checkpoint-before', changes={321: self.pages[cp.VOLUMES[2]], cp.LEAF: cp.seal(leaf)})

    def test_staging_read_only(self):
        root = build.stage(self.tmp, self.data, self.pin.hex())
        driver = (root / 'package/IcelandSourceStorage.cpp').read_text()
        self.assertNotIn('opd_ufs_unixnu_write(', driver)
        self.assertNotIn('opd_ufs_enable_system_store(', driver)
        self.assertIn('iceland_audit::check(', driver)
        self.assertIn('iceland_media::scan(', driver)
        self.assertIn('iceland_observed_apfs_role(', driver)
        self.assertNotIn('iceland_verified_apfs_role(', driver)
        self.assertIn('g_binding.begin(', driver)
        begin = driver.index('g_binding.begin(')
        self.assertLess(driver.index('__atomic_store_n(&g_observable, true', begin),
                        driver.index('iceland_ufs_io_unlock();', begin))
        forget = driver[driver.index('void iceland_forget_media('):driver.index('int iceland_observed_apfs_role(')]
        self.assertNotIn('__atomic_load_n', forget)
        self.assertIn('__atomic_store_n(&g_observable, false', forget)
        self.assertNotIn('opd2513_ufs_heartbeat_flush(', driver)
        self.assertNotIn('opd2513_psci_reset_now(', driver)
        window = (root / 'package/IcelandUfs.cpp').read_text()
        for name in ('opd_ufs_unixnu_write', 'opd_ufs_unixnu_sync', 'iceland_create_ufs_window'):
            self.assertNotIn(name + '(', window)
        for name in ('iceland_create_ram_block', 'iceland_ufs_window_authenticates'):
            self.assertIn(name + '(', window)
        script = runpy.run_path(str(root / 'package/build-iceland-source-storage.py'))
        path = disk.CORE / 'drivers/RamBlock/NativeRamBlock.cpp'
        code = script['stage_system_disk'](path, self.tmp).read_text()
        self.assertIn('reportWriteProtection(bool *value) override { *value = true;', code)
        self.assertNotIn('writeBack = true;', code)
        self.assertNotIn('native_data_write_back = 1;', code)
        self.assertLess(code.index('return kIOReturnNotWritable;'), code.index('const uint64_t bytes = count * 512;'))
        self.assertLess(code.index('if (!iceland_system_resume('), code.index('  registerService();'))
        self.assertIn('stage, getRegistryEntryID()', code)
        self.assertIn('iceland_forget_media(getRegistryEntryID());', code)
        self.assertLess(code.index('iceland_forget_media(getRegistryEntryID());'),
                        code.index('IOBlockStorageDevice::stop(provider);'))

    def test_reject_other_archive_member_io(self):
        symbols = ('\nIcelandSourceStorage.o:\n_opd_ufs_unixnu_read\n_opd_ufs_unixnu_init\n'
                   '_opd_ufs_unixnu_gpt_check\nIcelandUfs.late.o:\n_opd_ufs_unixnu_read\n')
        build.check_symbols(symbols)
        for forbidden in ('_opd_ufs_unixnu_sync', '_opd_ufs_unixnu_write', '_opd_ufs_enable_system_store',
                          '_opd2513_ufs_heartbeat_flush', '_opd2513_psci_reset_now', '_iceland_create_ufs_window',
                          '_opd_ufs_unixnu_new_method'):
            with self.subTest(forbidden=forbidden), self.assertRaises(ValueError):
                build.check_symbols(symbols + forbidden + '\n')
        with self.assertRaises(ValueError):
            build.check_symbols(symbols.replace('_opd_ufs_unixnu_read', ''))

    def test_reject_unpinned_or_existing_output(self):
        data = self.tmp / 'fixture'
        data.write_bytes(self.data)
        with self.assertRaises(ValueError):
            build.read_map(data, 'f' * 96)
        with self.assertRaises(ValueError):
            build.build(self.tmp, data, self.pin.hex(), data)
        self.assertEqual(data.read_bytes(), self.data)


def difference(original, updated):
    """Only compare regular 299 GiB scratch files. Never export the changed pages."""
    changes = {}
    with store._source(original, store.DISK_BYTES) as (a, _), store._source(updated, store.DISK_BYTES) as (b, _):
        spans = sorted(run for fd in (a, b) for run in store._extents(fd, 0, store.DISK_BYTES))
        end = 0
        for start, stop in spans:
            for offset in range(max(end, start), stop, 4 << 20):
                size = min(4 << 20, stop-offset)
                old, new = (store._read(fd, offset, size) for fd in (a, b))
                if old == new:
                    continue
                for j in range(0, size, 4096):
                    if old[j:j+4096] != new[j:j+4096]:
                        if len(changes) >= 8192:
                            raise ValueError('replay exceeds 8192 changed pages')
                        changes[(offset+j)//4096] = new[j:j+4096]
            end = max(end, stop)
    return changes


def checked_changes(original, updated, installed, reference, mapping, raw, pin):
    # Keep identity, size and timestamps stable across the independent walks.
    with store._source(original, store.DISK_BYTES) as (_, old), \
            store._source(updated, store.DISK_BYTES) as (_, new):
        if os.path.samestat(old, new):
            raise ValueError('expected an independent changed disk')
        store.verify(original, installed)
        if reference is not None:
            maps.verify_store(reference, mapping, pin, installed)
            if maps.inventory(reference, updated)[0] != raw:
                raise ValueError('changed protected allocation or content')
        return difference(original, updated)


def checked_trial(test, installed, compare, reference, mapping, raw, pin, crash):
    with store._source(installed, store.STORE_BYTES) as (fd, original):
        changes = None
        if compare:
            changes = checked_changes(*compare, installed, reference, mapping, raw, pin)
        store._stable(fd, installed, original)
        return invoke_open(test, fd, raw, bytes.fromhex(pin), changes=changes,
                           fault='crash' if crash else None)


def check_files():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', type=Path, required=True)
    parser.add_argument('--mapping', type=Path, required=True)
    parser.add_argument('--pin', required=True)
    parser.add_argument('--compare', nargs=2, type=Path, metavar=('ORIGINAL', 'UPDATED'))
    parser.add_argument('--reference', type=Path, help='rewalk file extents and free space for both endpoints')
    parser.add_argument('--crash-test', action='store_true', help='interrupt and recover new private scratch files')
    args = parser.parse_args()
    if args.reference and not args.compare:
        parser.error('--reference requires --compare')
    if args.crash_test and not (args.compare and args.reference):
        parser.error('--crash-test requires both --reference and --compare')
    raw = build.read_map(args.mapping, args.pin)
    with tempfile.TemporaryDirectory() as tmp:
        code, stage = checked_trial(binary(tmp), args.check, args.compare, args.reference,
                                    args.mapping, raw, args.pin, args.crash_test)
        print(stage)
        return code


if __name__ == '__main__':
    if '--check' in sys.argv:
        sys.exit(check_files())
    unittest.main()
