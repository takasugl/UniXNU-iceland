# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Actual volatile bridge with the same synthetic registry as the frozen trial."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_frozen_boot as fixtures
import test_frozen_driver as driver
import build_live_trial as trial

HERE = Path(__file__).resolve().parent


class TrialDriver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        cls.exe = folder/'test'
        header, cls.stream = driver.fixture()
        (folder/'PrivateFrozen.h').write_text(header)
        (folder/'IcelandFrozenDriver.h').write_text(trial.bridge((HERE/'IcelandFrozenDriver.h').read_text()))
        source = (HERE/'test_frozen_driver.cpp').read_text()
        source = trial.once(source,'#include "IcelandFrozenDriver.h"','''#include "IcelandFrozenDriver.h"
static constexpr size_t frozenMapSize = 272;
#define iceland_audit_map mapping.data()
#include "IcelandTrialDriver.h"
#undef iceland_audit_map
static std::vector<uint8_t> trialMemory(trialBytes);''')
        source = trial.once(source, '    persist::Overlay overlay{};', '    static persist::Overlay overlay{};')
        source = trial.once(source, '    std::vector<uint8_t> bitmap(', '    static std::vector<uint8_t> bitmap(')
        source = trial.once(source,'    assert(frozen.publish(providerID,snapshot));',
                            '    assert(trialAttach(overlay,snapshot,trialMemory.data()));\n'
                            '    assert(frozen.publish(providerID,snapshot));')
        source = trial.once(source,'    publish();', '''    publish();
    if (!strncmp(argv[1],"trial-",6)) return exercise(argv[1]+6);''')
        source = trial.once(source,'int main(int argc, char **argv) {',
                            '#include "test_trial_driver.inc"\nint main(int argc, char **argv) {')
        (folder/'input.cpp').write_text(source)
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-Wall', '-Wextra', '-Werror',
                        '-O2', '-fno-exceptions', '-fno-rtti', '-I', folder, '-I', HERE,
                        '-I', fixtures.disk.CORE/'drivers/RamBlock', 'input.cpp', *libs, '-o', cls.exe],
                       cwd=folder, check=True, timeout=60)

    def test_bound_roles_and_barriers(self):
        for mode in ('early', 'owner', 'data', 'vm', 'resolve', 'wrong', 'loss', 'stop', 'immutable', 'corrupt', 'reuse'):
            with self.subTest(mode=mode):
                subprocess.run([self.exe, 'trial-'+mode], cwd=self.exe.parent, input=self.stream,
                               check=True, timeout=20)


class TrialBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = fixtures.FrozenBoot
        cls.addClassCleanup(cls.f.doClassCleanups)
        cls.f.setUpClass()

    def test_volatile_separate_from_read_only(self):
        for volatile in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                raw, proof = self.f.raw, self.f.proof
                pin, _ = trial.boot.verify(raw, proof)
                pkg = trial.boot.build.stage(work, raw, pin.hex())/'package'
                trial.boot.prepare(pkg,raw,proof)
                if volatile:
                    trial.prepare(pkg)
                storage = (pkg/'IcelandSourceStorage.cpp').read_text()
                markers = ('creating trial disk', 'checking disk layout', 'checking volume contents',
                           'audit read %u GiB', 'audit read failed', 'volume check returned %u',
                           'RAM pool %u, binding %u', 'trial disk ready')
                for marker in markers:
                    self.assertEqual(storage.count(marker), int(volatile), marker)
                if volatile:
                    self.assertLess(storage.index('checking volume contents'), storage.index('iceland_audit::check('))
                    self.assertLess(storage.index('iceland_audit::check('), storage.index('volume check returned'))
                    self.assertLess(storage.index('creating trial disk'), storage.index('trial disk ready'))
                    with self.assertRaises(ValueError):
                        trial.trace_storage(storage)
                script = runpy.run_path(str(pkg/'build-iceland-source-storage.py'))
                path = fixtures.disk.CORE/'drivers/RamBlock/NativeRamBlock.cpp'
                code = script['stage_system_disk'](path, work).read_text()
                self.assertEqual('iceland_trial_transfer(' in code, volatile)
                self.assertEqual('iceland_trial_barrier(' in code, volatile)
                self.assertEqual('iceland_trial_ready(' in code, volatile)
                self.assertEqual('directDiskIO(' not in code, volatile)
                self.assertEqual('return kIOReturnNotWritable;' in code, not volatile)
                self.assertNotIn('writeBack = true;', code)
                if volatile:
                    self.assertEqual(code.count('completion->action('), 1)
                    section = code[code.index('IOReturn NativeRamBlock::doAsyncReadWrite'):]
                    self.assertLess(section.index('IOLockLock(gate)'), section.index('iceland_trial_transfer('))
                    self.assertIn('IOLockUnlock(gate);\n  completion->action(', section)
                    self.assertNotIn('flushStore(false)', section)

    def test_indexed_requires_private_inputs_and_full_audit(self):
        raw, proof = self.f.raw, self.f.proof
        build = trial.boot.build
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root/'sample'
            fixtures.fixture.synthetic(store)
            for args in (dict(indexed_store=store), dict(reference=root),
                         dict(indexed_store=True, reference=root),
                         dict(indexed_store=store, reference=root, volatile_trial=False)):
                with self.assertRaisesRegex(ValueError, 'indexed trial'):
                    build.build(None, None, None, None, frozen=proof, **dict({'volatile_trial': True}, **args))
            pin, _ = trial.boot.verify(raw, proof)
            pkg = build.stage(root, raw, pin.hex())/'package'
            trial.boot.prepare(pkg, raw, proof)
            with self.assertRaisesRegex(ValueError, 'volatile driver'):
                trial.prepare_indexed(pkg, store, root, raw, proof)
            trial.prepare(pkg, journal=True)
            driver = pkg/'IcelandSourceStorage.cpp'
            before = driver.read_bytes()
            with patch.object(trial.boot, 'validate', side_effect=ValueError('audit failed')) as audit:
                with self.assertRaisesRegex(ValueError, 'audit failed'):
                    trial.prepare_indexed(pkg, store, root, raw, proof)
                audit.assert_called_once()
            self.assertEqual(before, driver.read_bytes())
            with store.open('r+b') as disk:
                disk.seek(128*trial.boot.fs.CHUNK)
                disk.write(b'x')
            with self.assertRaisesRegex(ValueError, 'different physical store'):
                trial.prepare_indexed(pkg, store, root, raw, proof)
            self.assertEqual(before, driver.read_bytes())

    def test_indexed_staging_only(self):
        raw, proof = self.f.raw, self.f.proof
        pin, _ = trial.boot.verify(raw, proof)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root/'sample'
            fixtures.fixture.synthetic(store)
            pkg = trial.boot.build.stage(root, raw, pin.hex())/'package'
            trial.boot.prepare(pkg, raw, proof)
            trial.prepare(pkg, journal=True)
            with patch.object(trial.boot, 'validate', return_value=pin) as audit:
                trial.prepare_indexed(pkg, store, root, raw, proof)
                self.assertEqual(audit.call_args.args[:4], (store, root, raw, proof))
            text = (pkg/'IcelandSourceStorage.cpp').read_text()
            self.assertEqual(text.count('iceland_audit::indexed('), 1)
            self.assertEqual(text.count('verdict == iceland_audit::Result::Indexed'), 2)
            self.assertNotIn('Result::Complete', text)
            self.assertNotIn('iceland_audit::check(', text)
            self.assertIn('frozen.readIndexed(io,', (pkg/'IcelandFrozenDriver.h').read_text())
            self.assertIn('iceland_trial_stage(8)', text)
            self.assertNotIn('opd_ufs_unixnu_write(', text)

    def test_unsigned_trial_rejected(self):
        with self.assertRaisesRegex(ValueError, 'frozen proof'):
            trial.boot.build.build(None,None,None,None,volatile_trial=True)


if __name__ == '__main__':
    unittest.main()
