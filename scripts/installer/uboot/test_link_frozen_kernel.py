# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic final-link regression tests. No compiler, linker, nm or kernel required."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import link_frozen_kernel as kernel

# Keep the expected entry points independent of the implementation's lists.
PROVIDERS = (
    'native_owner_root_checkpoint', 'native_owner_root_accepted_checkpoint',
    'native_owner_publish_boot_manifest', 'IOGetBootManifestHash', 'iceland_check_system_root',
    'iceland_observed_apfs_role', 'iceland_verified_apfs_role', 'native_verified_block_volume_device',
    'native_verified_block_root_authorized', 'native_verified_block_manifest_sha384',
    'native_ram_block_volume_seed', 'iceland_forget_media', 'iceland_system_resume', 'VNOP_IOCTL',
)
ROWS = ['fffffff007123abc (__TEXT_EXEC,__text) external _'+name for name in PROVIDERS]
IMAGE = bytes.fromhex('cffaedfe0c000001020000c002000000') + b'original'
TRIAL = IMAGE[:16] + b'changed'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FinalSymbols(unittest.TestCase):
    def test_strong_unique_executable_providers(self):
        kernel.final_symbols('\n'.join(ROWS))
        for i, row in enumerate(ROWS):
            for bad in ('', row+'\n'+row, row.replace('external', 'weak external'),
                        row.replace('__TEXT_EXEC', '__TEXT'), row.replace('__text', '__data'),
                        '(undefined) external _'+PROVIDERS[i], row[1:]):
                with self.subTest(name=PROVIDERS[i], bad=bad), self.assertRaises(ValueError):
                    kernel.final_symbols('\n'.join(ROWS[:i]+[bad]+ROWS[i+1:]))

    def test_no_legacy_factory(self):
        for row in ('(undefined) external', 'fffffff007abcdef (__TEXT_EXEC,__text) external'):
            with self.assertRaises(ValueError):
                kernel.final_symbols('\n'.join(ROWS+[row+' _iceland_create_ufs_window']))

    def test_regular_nonempty_inputs_and_ordered_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            a, b, link = root/'a', root/'b', root/'symlink'
            a.write_bytes(b'a')
            b.write_bytes(b'b')
            link.symlink_to(a)
            expected = sha(hashlib.sha256(b'a').digest()+hashlib.sha256(b'b').digest())
            self.assertEqual(kernel.digest([a,b]), expected)
            self.assertNotEqual(kernel.digest([b,a]), expected)
            b.write_bytes(b'')
            for path in (root, b, link):
                with self.assertRaises(ValueError):
                    kernel.read(path)


class FrozenLink(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = root
        self.tree = root / 'plus37 with spaces'
        self.obj = self.tree / kernel.OBJ
        self.targets = [self.obj/n for n in ('bsd/DEVELOPMENT/kern_exec.o', 'bsd/DEVELOPMENT/bsd_init.o',
                                              'iokit/DEVELOPMENT/IOKitBSDInit.cpo',
                                              'bsd/DEVELOPMENT/vfs_syscalls.o')]
        self.objects = [self.obj/f'unit-{i}.o' for i in range(1088)]
        self.objects[101:105] = self.targets
        self.tail = [self.obj/n for n in ('lastkerneldataconst.o','lastkernelconstructor.o','nonlto.o','version.o')]
        self.archives = [self.tree/'build/unchanged.a', self.tree/'build/sheng-ufs/libShengUfs.a',
                         self.tree/'.cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a']
        self.old = '-Wl,-force_load,'+str(self.archives[1])
        self.flags = [str(kernel.mounts.BIN/'clang++'), '-nostdlib', '-arch', 'arm64e', '-lcc_kext']
        self.libraries = [str(self.archives[0]), self.old, '-lfirehose_kernel']
        self.data = {p: p.name.encode() for p in self.objects+self.tail+self.archives}
        self.data[self.obj/kernel.IMAGE] = IMAGE
        recipes = {'.LDFLAGS': ' '.join(self.flags).encode()+b'\n\0',
                   'link.filelist': ''.join(str(p)+'\n' for p in self.objects).encode(),
                   kernel.LIBS: ' '.join(self.libraries).encode(),
                   'all-alias.exp': b'alias', 'symbolsets.plist': b'symbols'}
        self.assertEqual(set(recipes), set(kernel.RECIPES))
        self.data.update({self.obj/n: v for n,v in recipes.items()})
        self.pins = {n: sha(v.replace(bytes(self.tree), b'TREE')) for n,v in recipes.items()}

        def digest(paths):
            return sha(b''.join(hashlib.sha256(self.data[p]).digest() for p in paths))

        self.base = kernel.Baseline(sha(IMAGE), digest(self.objects+self.tail), digest(self.archives))
        self.enterContext(patch.object(kernel, 'RECIPES', self.pins))
        self.enterContext(patch.object(kernel, 'read', self.data.__getitem__))
        # No subprocess may run. Both command paths are simulated.
        self.run_command = self.enterContext(patch.object(kernel.subprocess, 'run', side_effect=self.linker))
        self.enterContext(patch.object(kernel.subprocess, 'check_output', side_effect=self.nm))
        self.fault = None

    def linker(self, command, **options):
        cwd = options['cwd']
        trial = cwd.name == 'read-only-link'
        self.assertIn(cwd.name, ('original-link','read-only-link'))
        self.assertEqual(options['env']['ZERO_AR_DATE'], '1')
        self.assertEqual(options['env']['RC_ProjectSourceVersion'], '12377.121.6')
        objects = self.objects.copy()
        libraries = self.libraries.copy()
        if trial:
            objects[101:105] = [cwd.parent/'trial'/p.name for p in self.targets]
            libraries[1] = '-Wl,-force_load,'+str(cwd.parent/'StorageAudit.a')
        self.assertEqual((cwd/'link.filelist').read_text().splitlines(), list(map(str,objects)))
        self.assertEqual(command, [*self.flags[:-1], '-filelist', 'link.filelist', *self.tail,
                                   '-o', cwd/kernel.IMAGE, '-lcc_kext', *libraries])
        output = TRIAL if trial else IMAGE
        if self.fault == 'baseline' and not trial:
            output = TRIAL
        if self.fault == 'unchanged' and trial:
            output = IMAGE
        if self.fault == 'architecture' and trial:
            output = b'bad'+TRIAL[3:]
        if self.fault == 'drift' and trial:
            self.data[self.tail[-1]] = b'new version'
        self.data[cwd/kernel.IMAGE] = output
        warnings = 'ld: warning: original\n'
        if self.fault == 'warning' and trial:
            warnings = 'ld: warning: changed\n'
        return subprocess.CompletedProcess(command, int(self.fault == 'failed' and trial), '', warnings)

    def nm(self, command, **options):
        self.assertEqual(command[0], kernel.mounts.BIN/'nm')
        self.assertEqual(command[2], kernel.IMAGE)
        trial = options['cwd'].name == 'read-only-link'
        if command[1] == '-u':
            return b'_missing' if trial and self.fault == 'undefined' else b''
        self.assertTrue(trial)
        self.assertEqual(command[1], '-m')
        return '\n'.join(ROWS[:-1] if self.fault == 'provider' else ROWS)

    def test_bad_pins_and_paths_stop_before_link(self):
        for bad in (None, tuple(self.base), self.base._replace(kernel='0'*63),
                    self.base._replace(libraries='F'*64), self.base._replace(objects=bytes(64))):
            with self.assertRaises(ValueError):
                kernel.recipe(self.tree, bad)
        for path in (Path('relative'), self.root/'comma,name', self.root/'with\nline'):
            with self.assertRaises(ValueError):
                kernel.recipe(path, self.base)
        for key in kernel.Baseline._fields:
            with self.subTest(pin=key), self.assertRaises(ValueError):
                kernel.recipe(self.tree, self.base._replace(**{key: '0'*64}))
        self.run_command.assert_not_called()

    def test_reject_changed_recipe_or_build_input(self):
        for p in ([self.obj/n for n in kernel.RECIPES] + self.tail + self.archives +
                  self.targets + [self.objects[-1], self.obj/kernel.IMAGE]):
            with self.subTest(file=p.name), patch.dict(self.data,{p:self.data[p]+b'x'}):
                with self.assertRaises(ValueError):
                    kernel.recipe(self.tree,self.base)
        self.run_command.assert_not_called()

    def test_reject_ambiguous_replacement_even_with_matching_recipe_pin(self):
        listing = self.data[self.obj/'link.filelist']
        for name, data in (('link.filelist', listing.replace(bytes(self.targets[1]), bytes(self.targets[0]))),
                           ('link.filelist', listing + bytes(self.objects[1])+b'\n'),
                           (kernel.LIBS, (self.old+' '+self.old).encode()),
                           (kernel.LIBS, b'-lfirehose_kernel'),
                           ('.LDFLAGS', b'other-compiler -lcc_kext')):
            with self.subTest(recipe=name), patch.dict(self.data,{self.obj/name:data}), \
                    patch.dict(self.pins,{name:sha(data.replace(bytes(self.tree),b'TREE'))}):
                with self.assertRaisesRegex(ValueError, 'unexpected link inputs'):
                    kernel.recipe(self.tree,self.base)
        self.run_command.assert_not_called()

    def test_exact_replacements_do_not_authorize_boot(self):
        report = kernel.link(self.tree,self.root,self.base)
        self.assertEqual(self.run_command.call_count,2)
        self.assertTrue(report['full_kernel_linked'])
        self.assertEqual((report['link_warnings'],report['unresolved']), (1,0))
        for flag in ('kext_prelinked','boot_authorized','device_tested'):
            self.assertIs(report[flag],False)

    def test_baseline_mismatch_prevents_trial(self):
        self.fault = 'baseline'
        with self.assertRaisesRegex(ValueError,'baseline'):
            kernel.link(self.tree,self.root,self.base)
        self.assertEqual(self.run_command.call_count,1)
        self.assertFalse((self.root/'read-only-link').exists())

    def test_bad_trial_or_source_change_cannot_succeed(self):
        for fault in ('failed','architecture','undefined','provider','unchanged','warning','drift'):
            work = self.root/fault
            work.mkdir(mode=0o700)
            self.fault = fault
            self.run_command.reset_mock()
            with self.subTest(fault=fault), patch.dict(self.data), self.assertRaises(ValueError):
                kernel.link(self.tree,work,self.base)
            self.assertEqual(self.run_command.call_count,2)

    def test_reject_shared_or_versioned_scratch(self):
        for work in (self.tree, self.root/'git', self.root/'shared', self.root/'comma,name'):
            work.mkdir(mode=0o700)
            if work.name=='git':
                (work/'.git').mkdir()
            if work.name=='shared':
                work.chmod(0o755)
            with self.assertRaisesRegex(ValueError,'private scratch'):
                kernel.link(self.tree,work,self.base)
        self.run_command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
