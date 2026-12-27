#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline transactions, using temporary regular files and throwaway signing keys.

Run normally for synthetic cases. --history WORKSPACE additionally copies a
private simulation fixture into a fresh temp directory; never runs a loader,
touches attached devices or signs with a production key. The history exercise
uses an existing picker as a stand-in for the new, same-payload loader.
"""
import gzip
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

import iceland_backup as backup
import iceland_center as center
import iceland_firstboot as fb
import iceland_layout as layout
import iceland_probe as ip
import iceland_sign as signer
import iceland_update as updates
from test_iceland_layout import manifest, metadata, seed
from test_iceland_probe import gpt_pair, profile
from test_iceland_firstboot import payload
from test_iceland_origin import direct_boot

B, M = center.BLOCK, center.M
HISTORY = os.getenv('ICELAND_CENTER_WORKSPACE')
if __name__ == '__main__' and '--history' in sys.argv:
    index = sys.argv.index('--history')
    del sys.argv[index]
    HISTORY = sys.argv.pop(index) if len(sys.argv) > index and not sys.argv[index].startswith('-') else '.'


class PowerCut(Exception):
    pass


class TransactionBase(unittest.TestCase):
    history = False

    def replace(self, replacement):
        replacement.start()
        self.addCleanup(replacement.stop)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sim = self.root / 'device'
        self.sim.mkdir(mode=0o700)
        self.tail = self.sim / 'reserved.img'
        self.boot = self.sim / 'boot_b.img'
        self.provision = self.root / 'provision'
        self.provision.mkdir()
        self.snapshot = self.root / 'pre-install'
        self.key, self.pub = self.root / 'test.key', self.root / 'test.pub'
        for name in ('_identity', '_devices', '_live', '_block'):
            self.replace(patch.object(ip, name, side_effect=AssertionError('unexpected live access')))
        self.replace(patch.object(updates.urllib.request, 'build_opener', side_effect=AssertionError('network')))
        self.replace(patch.dict(ip.KNOWN_IMAGES))
        updates._openssl('genpkey', '-algorithm', 'ED25519', '-out', self.key)
        self.key.chmod(0o600)
        updates._openssl('pkey', '-in', self.key, '-pubout', '-out', self.pub)
        self.empty_tail()
        if self.history:
            prefix, kit = self.history_fixture()
        else:
            prefix, kit = self.synthetic_fixture()
        self.original = self.boot.read_bytes()
        self.assertEqual(ip.digest(self.original), center.SOURCE)
        self.installed = ip.digest(prefix + self.original[M:])
        self.sign_deployment(prefix, kit)
        before = self.protected()
        self.addCleanup(lambda: self.assertEqual(self.protected(), before))
        self.store = self.new_store()
        result = self.store.backup(self.snapshot)
        self.assertFalse(result['current_backup'])
        self.receipt = result['manifest_sha256']

    def synthetic_fixture(self):
        # Keep address boundaries and on-disk GPT / overlay formats real;
        # replace only the identity pins and the large private boot payloads.
        self.replace(patch.multiple(updates, UEFI=M, ESP=2*M))
        self.replace(patch.multiple(fb, UEFI=M, ESP=2*M))
        profile(self.sim)
        p, b = gpt_pair()
        root, disk = manifest(), seed()
        android = b'Android'.ljust(M+B, b'A')
        original = b'ANDROID!base'.ljust(M+B, b'x')
        for name, content in [('gpt-primary.img', p), ('gpt-backup.img', b), ('root-header.bin', root),
                              ('metadata.bin', metadata(disk)), ('boot_a.img', android),
                              ('boot_b.img', original)]:
            (self.sim / name).write_bytes(content)

        def inspect(blob):
            sha = ip.digest(blob)
            ip.require(sha in ip.KNOWN_IMAGES, 'unrecognized synthetic loader')
            return ip.KNOWN_IMAGES[sha], disk

        self.replace(patch.multiple(layout, ROOT_DIGEST=root[-32:].hex(),
                                    SEED_ID=layout.packed.seed_identity(*layout.packed.regions(disk))))
        self.replace(patch.multiple(center, BOOT=len(original), SOURCE=ip.digest(original)))
        self.replace(patch.multiple(ip, BOOT_BYTES=len(original), ANDROID_SHA256=ip.digest(android),
                                    SEED_BYTES=len(disk), SEED_SHA256=ip.digest(disk), inspect_boot=inspect))
        self.replace(patch.object(backup, 'ANDROID_SHA256', ip.digest(android)))
        self.replace(patch.dict(ip.SNAPSHOT, {'boot_b.img': len(original)}))
        ip.KNOWN_IMAGES[center.SOURCE] = 'plus32-gmem'
        return b'ANDROID!test'.ljust(M, b'L'), b'ANDROID!kit'.ljust(B, b'k')

    def history_fixture(self):
        out = Path(HISTORY)
        fixture = out / 'sim-device'
        for filename, size in dict(ip.SNAPSHOT, **{'boot_a.img': center.BOOT, 'device.json': 4096}).items():
            data = ip.regular(fixture / filename, size, exact=filename != 'device.json')
            (self.sim / filename).write_bytes(data)
        picker = ip.regular(out / 'picker.img', center.BOOT)
        self.assertEqual(ip.KNOWN_IMAGES[ip.digest(picker)], 'plus32-gmem-picker')
        kit = ip.regular(out / 'image/runtime-test/linux-efi-kit.img', 192*M, exact=False)
        return picker[:M], kit

    def sign_deployment(self, prefix, kit):
        doc = dict(schema='ICEMNT02', model='OPD2513', base=center.SOURCE, size=len(kit),
                   kit=ip.digest(kit), loader=ip.digest(prefix), installed=self.installed)
        path = self.provision / 'manifest.json'
        path.write_text(json.dumps(doc, sort_keys=True))
        (self.provision / 'manifest.sig').write_bytes(updates._openssl(
            'pkeyutl', '-sign', '-rawin', '-inkey', self.key, '-in', path))
        (self.provision / 'loader.bin').write_bytes(prefix)
        (self.provision / 'linux-efi-kit.img').write_bytes(kit)

    def direct(self, disk, *, sid=None, args='data-persist=2'):
        sid = sid or layout.packed.seed_identity(*layout.packed.regions(disk))
        kernel = (struct.pack('<II', 0xfeedfacf, 0x100000c) + bytes.fromhex(sid)
                  + bytes.fromhex(layout.ROOT_DIGEST)
                  + b'IcelandUfs: OPD2513 Data v1 resumed pages=\0'
                  + b'NativeRamBlock: OPD2513 refused Data state=\0')
        return direct_boot(gzip.compress(payload(kernel, disk, args=args), mtime=0))

    def release(self, version, candidate=None):
        if self.history:
            image = Path(HISTORY) / 'offline/boot.img'
        else:
            image = self.root / f'synthetic-{version}.img'
            if not image.exists():
                image.write_bytes(candidate if candidate is not None else self.direct(seed()))
        folder = self.root / str(version)
        if not folder.exists():
            signer.sign(image=image, key=self.key, version=version, out=folder)
        return folder

    def empty_tail(self):
        with self.tail.open('wb') as stream:
            stream.truncate(center.REGION)

    def poke(self, pos, content):
        self.assertTrue(0 <= pos <= center.REGION - len(content))
        with self.tail.open('r+b') as stream:
            stream.seek(pos)
            stream.write(content)

    def protected(self):
        checks = {file: ip.digest((self.sim / file).read_bytes()) for file in
                  ('boot_a.img', 'gpt-primary.img', 'gpt-backup.img', 'root-header.bin', 'metadata.bin')}
        with self.boot.open('rb') as boot:
            boot.seek(M)
            checks['boot_b after first MiB'] = ip.digest(boot.read())
        return checks

    def new_store(self, stop=None, armed=True):
        def checkpoint(event):
            if event == stop:
                raise PowerCut(event)
        return center.Store(self.sim, self.pub, armed=armed, checkpoint=checkpoint)

    def install(self, store=None):
        return (store or self.store).install(self.provision, self.snapshot, self.receipt)

    def consume(self):
        # Only emulate U-Boot's one-page equality check and ticket clear.
        seq, trial, active, other, page, pending = self.store._state()
        self.assertEqual((trial, pending), (1, True))
        expected = center.selector(seq, trial, active, other)
        self.assertEqual(self.store.read(3*B, B), expected)
        self.assertEqual(self.store.read(page*B, B), expected)
        self.poke(3*B, center.ZERO)
        self.assertTrue(self.store.inspect()['consumed'])

    def exercise(self):
        self.assertFalse(self.store.inspect()['owned'])
        info = self.install()
        self.assertTrue(info['ready'])
        self.assertEqual(info['boot_b_sha256'], self.installed)
        self.assertEqual(self.store.read(center.FACTORY, center.BOOT), self.original)
        evidence = b''.join((self.sim / name).read_bytes() for name in ip.SNAPSHOT if name != 'boot_b.img')
        self.assertEqual(self.store.read(center.RECORD, len(evidence)), evidence)
        update = self.release(37)
        staged = self.store.stage(update)
        self.assertTrue(staged['trial'])
        self.assertFalse(staged['consumed'])
        self.assertEqual((staged['active'], staged['alternate']), (32, 37))
        with self.assertRaises(ValueError):
            self.store.finish('confirm')
        self.consume()
        confirmed = self.store.finish('confirm')
        self.assertEqual((confirmed['active'], confirmed['alternate']), (37, 32))
        self.assertFalse(confirmed['trial'])
        self.assertEqual(self.store.finish('rollback')['active'], 32)
        with self.assertRaises(ValueError):
            self.store.restore_loader(self.snapshot, self.receipt)
        now = self.root / 'before-uninstall'
        receipt = self.store.backup(now)
        final = self.store.restore_loader(now, receipt['manifest_sha256'])
        self.assertFalse(final['ready'])
        self.assertEqual(self.boot.read_bytes(), self.original)


class TransactionTests(TransactionBase):
    def test_signed_other_seed_or_kernel_rejected_before_legacy_write(self):
        self.install()
        before = self.store._state()
        fresh = seed(fill=b'f')
        for i, data in enumerate((self.direct(fresh), self.direct(seed(), sid='11'*32),
                                   self.direct(seed(), args='data-reset=1'))):
            folder = self.release(37+i, data)
            with self.subTest(index=i), patch.object(self.store, '_write',
                                                     side_effect=AssertionError('unexpected device write')):
                with self.assertRaises(ValueError):
                    self.store.stage(folder)
                self.assertEqual(self.store._state(), before)

    def test_signed_incompatible_slot_cannot_be_confirmed_on_legacy(self):
        self.install()
        data = self.direct(seed(fill=b'f'))
        folder = self.release(37, data)
        raw = (folder / 'manifest.json').read_bytes()
        signature = (folder / 'manifest.sig').read_bytes()
        self.poke(center.SLOTS[1], data)
        self.poke(2*M, center.pack(struct.pack('<I', len(raw)) + signature + raw))
        item = (1, 37, len(data), center.digest(data))
        self.poke(2*B, center.selector(2, 1, center.DEFAULT, item))
        before = self.store._state()
        with self.assertRaises(ValueError):
            self.store.finish('confirm')
        self.assertEqual(self.store._state(), before)
        self.assertEqual(self.store.finish('cancel')['active'], 32)

    def test_install_trial_confirm_restore(self):
        self.exercise()

    def test_nonempty_tail_and_unarmed_rejected(self):
        with self.assertRaises(ValueError):
            self.install(self.new_store(armed=False))
        self.poke(center.REGION - 1, b'X')
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(self.boot.read_bytes(), self.original)
        self.assertEqual(self.store.read(center.FACTORY, B), center.ZERO)
        self.assertEqual(self.store.read(center.REGION - 1, 1), b'X')

    def test_bad_signature_or_wrong_backup(self):
        with self.assertRaises(ValueError):
            self.store.install(self.provision, self.snapshot, '0' * 64)
        (self.provision / 'manifest.sig').write_bytes(bytes(64))
        with self.assertRaises((updates.UpdateError, ValueError)):
            self.install()
        self.assertEqual(self.boot.read_bytes(), self.original)
        self.assertEqual(self.store.read(center.FACTORY, B), center.ZERO)

    def test_out_of_bounds_protected_and_aliases(self):
        self.store.inspect()
        for kind in ('boot_a', 'userdata', 'misc', 'data', 'gpt'):
            with self.assertRaises(ValueError), self.store._file(kind, True):
                self.fail('protected device opened')
        for offset, length in ((-B, B), (center.REGION, B), (center.REGION - 1, B)):
            with self.assertRaises(ValueError):
                self.store.read(offset, length)
        for pos, size in ((-B, B), (center.REGION, B), (B, 2*B), (0, 0), (1, B),
                          (center.PROOF, B+1), (center.KIT+B, B), (center.SLOTS[2]-B, 2*B)):
            with self.assertRaises(ValueError):
                self.store._write('inactive-image', pos, bytes(size))
        for name, pos, length in (('install-loader', B, M), ('install-loader', 0, M+B),
                                  ('restore-loader', 0, B), ('selector', 0, M)):
            with self.assertRaises(ValueError):
                self.store._write(name, pos, bytes(length), loader=True)
        for name, pos, length in (('inactive-image', center.FACTORY, 3*B),
                                  ('inactive-image', center.SLOTS[1], 2*B),
                                  ('selector', 3*B, B), ('kit', center.RECORD, B),
                                  ('inactive-authorization', center.PROOF, B),
                                  ('backup-original', center.FACTORY, B),
                                  ('unknown', 0, B)):
            with self.assertRaises(ValueError):
                self.store._write(name, pos, bytes(length))
        alias = self.sim / 'alias'
        os.link(self.tail, alias)
        with self.assertRaises(ValueError):
            self.store.read(0, B)
        alias.unlink()
        self.tail.rename(alias)
        self.tail.symlink_to(alias)
        with self.assertRaises(ValueError):
            self.store.read(0, B)
        self.assertEqual(self.boot.read_bytes(), self.original)

    def test_install_interruptions(self):
        for event in ('backup-original', 'backup-evidence', 'kit', 'proof', 'base-selection',
                      'owner', 'install-loader'):
            with self.subTest(event=event):
                self.empty_tail()
                self.boot.write_bytes(self.original)
                with self.assertRaises(PowerCut):
                    self.install(self.new_store(event))
                after = self.new_store().inspect()
                if event == 'install-loader':
                    self.assertTrue(after['ready'])
                    continue
                self.assertFalse(after['ready'])
                self.assertEqual(self.boot.read_bytes(), self.original)
                if event == 'owner':
                    self.assertTrue(self.install()['ready'])
                else:
                    self.assertFalse(after['owned'])
                    self.assertTrue(self.install()['ready'])

    def test_resume_preserves_unknown_content(self):
        with self.assertRaises(PowerCut):
            self.install(self.new_store('proof'))
        self.poke(center.KIT + 1,b'unknown')
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(self.store.read(center.KIT+1,7),b'unknown')
        self.assertEqual(self.boot.read_bytes(),self.original)

    def test_cancel_cut_does_not_fake_a_trial(self):
        self.install()
        self.store.stage(self.release(37))
        with self.assertRaises(PowerCut):
            self.new_store('selector').finish('cancel')
        state = self.store.inspect()
        self.assertFalse(state['trial'] or state['consumed'])
        self.assertEqual(state['active'],32)

    def test_unknown_header_never_reclaimed(self):
        self.poke(0,b'unknown')
        self.assertTrue(self.store.inspect()['occupied'])
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(self.boot.read_bytes(),self.original)

    def test_stage_interruptions_and_torn_selector(self):
        self.install()
        update = self.release(37)
        for event in ('inactive-image', 'inactive-authorization', 'trial-ticket', 'selector'):
            with self.subTest(event=event):
                with self.assertRaises(PowerCut):
                    self.new_store(event).stage(update)
                state = self.new_store().inspect()
                self.assertEqual(state['active'], 32)
                self.assertEqual(state['trial'], event == 'selector')
        self.poke(2*B + B - 2, b'xx')
        self.assertFalse(self.store.inspect()['trial'])
        self.assertEqual(self.store.inspect()['active'], 32)
        self.assertTrue(self.store.stage(update)['trial'])

    def test_cancel_and_corrupt_candidate(self):
        self.install()
        self.store.stage(self.release(37))
        self.poke(3*B, b'BROKEN')
        self.assertFalse(self.store.inspect()['consumed'])
        with self.assertRaises(ValueError):
            self.store.finish('confirm')
        self.assertEqual(self.store.finish('cancel')['active'], 32)
        self.store.stage(self.release(38))
        with self.assertRaises(ValueError):
            self.store.stage(self.release(39))
        self.consume()
        self.poke(center.SLOTS[1], b'BAD')
        with self.assertRaises(ValueError):
            self.store.finish('confirm')
        self.assertEqual(self.store.finish('cancel')['active'], 32)
        self.assertEqual(self.store.read(3*B, B), center.ZERO)

    def test_corrupt_recovery_or_factory_never_changes_loader(self):
        self.install()
        for address in (center.KIT, center.FACTORY):
            with self.subTest(address=address):
                saved = self.store.read(address, B)
                self.poke(address, b'BAD')
                with self.assertRaises(ValueError):
                    self.store.stage(self.release(37))
                self.assertEqual(ip.digest(self.boot.read_bytes()), self.installed)
                self.assertFalse(self.store.inspect()['trial'])
                self.poke(address, saved)

    def test_confirm_interruption_keeps_previous_active(self):
        self.install()
        self.store.stage(self.release(37))
        self.consume()
        write = self.store._write

        def before_commit(name, *args, **kwargs):
            if name == 'selector':
                raise PowerCut(name)
            return write(name, *args, **kwargs)

        with self.assertRaises(PowerCut), patch.object(self.store, '_write', before_commit):
            self.store.finish('confirm')
        self.assertEqual(self.store.inspect()['active'], 32)
        self.assertEqual(self.store.finish('confirm')['active'], 37)

    def test_alternate_overwrite_and_fallback(self):
        self.install()
        for version in (37, 38):
            self.store.stage(self.release(version))
            self.consume()
            self.assertEqual(self.store.finish('confirm')['active'], version)
        self.assertEqual(self.store.inspect()['alternate'], 37)
        with self.assertRaises(PowerCut):
            self.new_store('inactive-image').stage(self.release(39))
        state = self.store.inspect()
        self.assertEqual((state['active'], state['alternate'], state['trial']), (38, 32, False))
        self.assertEqual(self.store.finish('factory')['active'], 32)


@unittest.skipUnless(HISTORY, 'pass --history WORKSPACE for local private fixture integration')
class HistoricalIntegration(TransactionBase):
    history = True

    def test_detached_history(self):
        self.exercise()


if __name__ == '__main__':
    unittest.main()
