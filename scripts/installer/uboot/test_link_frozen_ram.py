# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic rejection tests for the mandatory fifth unit and frozen control."""
import hashlib
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import link_frozen_ram as trial


class FrozenRam(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.tree = self.work/'tree'
        self.names = ('kern_exec.o', 'bsd_init.o', 'IOKitBSDInit.cpo', 'vfs_syscalls.o')
        self.inputs = [self.work/n for n in (*self.names, 'StorageAudit.a')]
        self.log = self.work/'diag/pe_kprintf.o'
        self.prev = self.tree/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/pexpert/DEVELOPMENT/pe_kprintf.o'
        self.targets = [self.tree/n for n in self.names]
        self.old = '-Wl,-force_load,' + str(self.tree/'libShengUfs.a')
        self.libs = ['first', self.old, 'last']
        self.objects = [self.tree/'other.o', *self.targets, self.prev, self.tree/'end.o']
        self.recipe = (['clang++'], self.libs, self.objects, [], self.targets, self.old)

    def test_exactly_five_and_archive(self):
        _, libs, objects, _ = trial._plan(self.tree, self.recipe, self.inputs, self.log)
        self.assertEqual(libs, ['first', '-Wl,-force_load,' + str(self.inputs[-1]), 'last'])
        self.assertEqual(objects, [self.objects[0], *self.inputs[:-1], self.log, self.objects[-1]])
        self.assertEqual(self.objects[-2], self.prev)
        self.assertEqual(self.libs[1], self.old)

    def test_no_four_unit_fallback(self):
        for index, value in ((2, self.objects + [self.prev]), (2, self.objects[:-2]),
                             (1, [self.old]*2), (1, []), (4, self.targets[::-1])):
            recipe = list(self.recipe)
            recipe[index] = value
            with self.assertRaises(ValueError):
                trial._plan(self.tree, recipe, self.inputs, self.log)
        for files, diag in ((self.inputs[:-1], self.log), (self.inputs, self.prev),
                            (self.inputs, self.work/'other.o')):
            with self.assertRaises(ValueError):
                trial._plan(self.tree, self.recipe, files, diag)

    def test_copied_control_inputs_have_independent_identity(self):
        for f in self.inputs:
            f.write_bytes((b'!<arch>\n' if f.suffix == '.a' else trial.ram.ARM64E) + f.name.encode())
        pin = trial.kernel.digest(self.inputs)
        for i in range(6):
            folder = self.work/str(i)
            folder.mkdir()
            if i == 0:
                self.assertEqual(trial.kernel.digest(trial._copy(self.work, folder, pin)), pin)
                continue
            current = self.inputs[i-1]
            original = current.read_bytes()
            current.write_bytes(original + b'corrupt')
            with self.assertRaisesRegex(ValueError, 'identity'):
                trial._copy(self.work, folder, pin)
            current.write_bytes(original)

    def test_no_link_without_signed_inputs(self):
        self.tree.mkdir()
        out = self.work/'not-created'
        with patch.object(trial, '_emit') as emit, self.assertRaisesRegex(ValueError, 'signed frozen proof'):
            trial.rehearse(self.tree, out, None, None, b'bad', None, b'', None, self.work,
                           trial.Prior(*(['0'*64]*3)))
        emit.assert_not_called()
        self.assertFalse(out.exists())

    def test_wrong_control_stops_before_diagnostic(self):
        baseline = self.tree/trial.kernel.OBJ/trial.kernel.IMAGE
        baseline.parent.mkdir(parents=True)
        baseline.write_bytes(b'known plus37')
        for outcome in ('original', 'frozen', 'missing-log', 'replaced'):
            work = self.work/outcome
            (work/'controls').mkdir(parents=True)
            old = b'OPD2513LOG01'
            responses = {'original': b'wrong plus37' if outcome == 'original' else baseline.read_bytes(),
                         'frozen': b'wrong frozen' if outcome == 'frozen' else old}
            if outcome == 'missing-log':
                old = responses['frozen'] = b'not the logging control'
            calls = []

            def emit(_, folder, plan, _expected):
                calls.append(folder.name)
                folder.mkdir()
                (folder/trial.kernel.IMAGE).write_bytes(responses[folder.name])

            prior = trial.Prior('a'*64, trial.ram.sha(old), 'b'*64)
            with patch.object(trial.kernel, 'recipe', return_value=self.recipe), \
                    patch.object(trial.kernel, 'digest', return_value='c'*64 if outcome == 'replaced' else prior.inputs), \
                    patch.object(trial, '_emit', emit), patch.object(trial.ram, 'build') as build, \
                    self.assertRaisesRegex(ValueError, 'control'):
                trial._link(self.tree, work, self.work, self.inputs, None, prior, None, None)
            build.assert_not_called()
            self.assertEqual(calls, ['original'] if outcome in ('original', 'replaced') else ['original', 'frozen'])

    def test_final_providers_denials_and_both_table_pins(self):
        raw = b'synthetic map'
        proof = SimpleNamespace(index=b'synthetic index')
        before = b'-'*16 + b'OPD2513LOG01'
        map_pin, index_pin = [hashlib.sha384(v).digest() for v in (raw, proof.index)]
        image = before[:16] + map_pin + index_pin
        providers = trial.mounts.CHAIN_DEFS + trial.mounts.STORAGE + (
            'iceland_verified_apfs_role', 'iceland_forget_media', 'iceland_system_resume', 'VNOP_IOCTL',
            'iceland_import_frozen_seed', 'iceland_reject_frozen_write') + trial.ram.RETAINED
        lines = [f'fffffff007000000 (__TEXT_EXEC,__text) external _{name}' for name in providers]
        listing = '\n'.join(lines)
        code = ''.join(f'fff <_{name}>:\n fff: bti c\n fff: mov w0, #-0x1\n fff: ret\n\n'
                       for name in trial.ram.DENIED)

        def check(payload=image, symbols=listing, instructions=code, undefined=''):
            def run(_, args):
                return (undefined if '-u' in args else instructions), ''
            with patch.object(trial.mounts, '_symbols', return_value=symbols), patch.object(trial.ram, '_run', run):
                (self.work/trial.kernel.IMAGE).write_bytes(payload)
                return trial._check_output(self.work, before, raw, proof)

        self.assertEqual(check(), image)
        for bad in (image + b'OPD2513LOG01', image[:16]+map_pin, image[:16]+index_pin, image+raw, before):
            with self.assertRaises(ValueError):
                check(payload=bad)
        for name in ('iceland_reject_frozen_write', 'iceland_import_frozen_seed', 'iceland_verified_apfs_role',
                     'ice_diag_ram', 'opd_ring', 'opd_ufs_unixnu_read'):
            with self.assertRaises(ValueError):
                check(symbols=listing.replace('_'+name+'\n', '_wrong\n'))
        with self.assertRaises(ValueError):
            check(symbols=listing+'\nfffffff007000000 (__TEXT_EXEC,__text) external _opd_ufs_flush')
        with self.assertRaises(ValueError):
            check(instructions=code.replace('#-0x1', '#0'))
        with self.assertRaises(ValueError):
            check(undefined='_iceland_verified_apfs_role')


if __name__ == '__main__':
    unittest.main()
