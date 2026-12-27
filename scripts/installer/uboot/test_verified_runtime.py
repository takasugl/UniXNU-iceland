# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Use only private fixtures and a locally rebuilt verifier on Linux ARM64."""
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import sys
import types
import uuid
import unittest
from unittest.mock import Mock, patch

import signed_map as sm

ROOT = Path('/opt/iceland')
LIB = ROOT / 'verified-root.so'
ELF = bytes.fromhex('7f454c46020101') + bytes(9) + bytes.fromhex('0300b70001000000') + bytes(40)
PIN = hashlib.sha256(ELF).hexdigest()


class Files:
    """Map the three fixed directories to a private fixture, simulate root ownership."""
    def __init__(self, base):
        self.root = base
        self.path = base / LIB.relative_to('/')
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(ELF)
        self.path.chmod(0o444)
        self.uid, self.gid = 0, 0
        self.opened = []
        self.forged = self.foreign = False

    def __getattr__(self, key):
        return getattr(os, key)

    def translate(self, path):
        if str(path).startswith('/proc/self/fd/'):
            return path
        if Path(path).is_absolute():
            return self.root / Path(path).relative_to('/')
        return path

    def meta(self, st):
        return types.SimpleNamespace(**{k: getattr(st,k) for k in (
            'st_dev', 'st_ino', 'st_mode', 'st_size', 'st_nlink', 'st_ctime_ns', 'st_mtime_ns')},
            st_uid=self.uid, st_gid=self.gid)

    def open(self, path, flags, **kwargs):
        if not flags & os.O_NOFOLLOW:
            raise AssertionError('missing nofollow')
        self.opened.append(str(path))
        return os.open(self.translate(path), flags, **kwargs)

    def fstat(self, fd):
        result = self.meta(os.fstat(fd))
        if self.foreign and stat.S_ISREG(result.st_mode):
            result.st_dev += 1
        return result

    def stat(self, path, **kwargs):
        if str(path).startswith('/proc/self/fd/'):
            result = self.fstat(int(Path(path).name))
            result.st_ino += int(self.forged)
            return result
        result = self.meta(os.stat(self.translate(path), **kwargs))
        if self.foreign:
            result.st_dev += 1
        return result


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fs = Files(root)
        self.enterContext(patch.object(sm, 'os', self.fs))
        self.enterContext(patch.object(sm, '_RESCUE', True))
        self.enterContext(patch.object(sm, '_selected', None))
        self.enterContext(patch.object(sm, '_host', side_effect=AssertionError('unexpected compiler')))
        self.loader = self.enterContext(patch.object(sm.c, 'CDLL', side_effect=self.load))
        self.lib = Mock()

    def load(self, name):
        self.assertRegex(name, r'^/proc/self/fd/[0-9]+$')
        fd = int(Path(name).name)
        self.assertEqual(os.pread(fd, len(ELF), 0), ELF)
        self.assertTrue(os.path.samestat(os.fstat(fd), self.fs.path.stat()))
        return self.lib

    def reject(self, pin=PIN):
        with self.assertRaises((ValueError, OSError)):
            sm.use_rescue_verifier(pin)
        self.loader.assert_not_called()
        with self.assertRaises(ValueError):
            sm._native()

    def test_no_fallback_no_search_and_no_repin(self):
        with self.assertRaises(ValueError):
            sm._native()
        with patch.dict(os.environ, {'UNIXNU_ROOT': '/invalid', 'ICELAND_VERIFIER': '/wrong'}):
            sm.use_rescue_verifier(PIN)
            self.assertIs(sm._native(), self.lib)
            sm.use_rescue_verifier(PIN)
        self.loader.assert_called_once()
        self.assertEqual(self.fs.opened, ['/', 'opt', 'iceland', 'verified-root.so'])
        with self.assertRaises(ValueError):
            sm.use_rescue_verifier('a'*64)
        self.assertIs(sm._native(), self.lib)

    def test_digest_and_platform(self):
        for value in (None, b'a'*64, 'A'*64, PIN+' ', '0'*64, 'f'*64):
            self.reject(value)
        with patch.object(sm, '_RESCUE', False):
            with self.assertRaises(ValueError):
                sm.use_rescue_verifier(PIN)
        for p in (ROOT, ROOT/'uboot'):
            self.assertTrue(sm._rescue_location('linux', p))
            self.assertFalse(sm._rescue_location('darwin', p))
        self.assertFalse(sm._rescue_location('linux', ROOT/'cache'))

    def test_machine_and_object_type(self):
        self.fs.path.chmod(0o600)
        changed = ELF[:18] + b'\x3e\0' + ELF[20:]
        self.fs.path.write_bytes(changed)
        self.fs.path.chmod(0o444)
        self.reject(hashlib.sha256(changed).hexdigest())

    def test_owner_and_permissions(self):
        self.fs.uid=501
        self.reject()
        self.fs.uid,self.fs.gid=0,501
        self.reject()
        self.fs.gid=0
        self.fs.path.chmod(0o644)
        self.reject()
        self.fs.path.chmod(0o444)
        self.fs.path.parent.chmod(0o777)
        self.reject()

    def test_foreign_filesystem_and_disabled_build(self):
        self.fs.foreign = True
        self.reject()
        with self.assertRaises(ValueError):
            sm._compile(None)

    def test_aliases_and_substitution(self):
        self.fs.forged=True
        self.reject()
        self.fs.forged=False
        move=self.fs.path.with_name('moved')
        move.hardlink_to(self.fs.path)
        self.reject()
        self.fs.path.unlink()
        self.fs.path.symlink_to(move)
        self.reject()
        self.fs.path.unlink()
        move.rename(self.fs.path)
        parent=self.fs.path.parent
        moved=parent.with_name('cache')
        parent.rename(moved)
        parent.symlink_to(moved)
        self.reject()

    def test_path_replacement_during_hash(self):
        old = os.pread
        def replaced(fd, n, at):
            data = old(fd,n,at)
            before = self.fs.path
            after = before.with_name('copy')
            after.write_bytes(ELF)
            after.chmod(0o444)
            after.replace(before)
            return data
        with patch.object(self.fs, 'pread', side_effect=replaced):
            self.reject()


class BuildTests(unittest.TestCase):
    def test_loader_dependency_allowlist(self):
        import build_verified_runtime as build
        manifest = ' 0x01 (NEEDED) Shared library: [libcrypto.so.3]\n 0x01 (NEEDED) Shared library: [libc.so.6]\n'
        with patch.object(build.subprocess, 'check_output', return_value=manifest) as fetch:
            build._check_linkage('fixture')
            loader = ' 0x01 (NEEDED) Shared library: [ld-linux-aarch64.so.1]\n'
            fetch.return_value = manifest + loader
            build._check_linkage('fixture')
            for text in ('', manifest.replace('libcrypto.so.3','libssl.so.3'),
                         manifest + loader.replace('aarch64', 'x86-64'),
                         manifest + loader.replace('[ld-', '[/usr/lib/ld-'),
                         manifest + loader.replace('ld-linux-aarch64.so.1', 'libstdc++.so.6'),
                         manifest + ' 0x01 (NEEDED) Shared library: [/cache/alt.so]\n',
                         manifest + ' 0x1d (RUNPATH) Library runpath: [/cache]\n',
                         manifest + ' 0x0f (RPATH) Library rpath: [/cache]\n',
                         manifest + ' 0x0f (AUDIT) Audit library: [alt.so]\n'):
                fetch.return_value = text
                with self.assertRaises(ValueError):
                    build._check_linkage('fixture')

    @unittest.skipUnless(sys.platform == 'linux' and os.uname().machine == 'aarch64',
                         'requires Linux ARM64 builder')
    def test_linux_arm64_build_and_verify(self):
        import build_verified_runtime as build
        import test_signed_map as fixtures
        raw, ident = fixtures.synthetic(497), uuid.uuid4()
        signed, anchor = fixtures.sign_for_test(raw, 11, ident)
        with tempfile.TemporaryDirectory() as tmp:
            files = Files(Path(tmp))
            files.path.unlink()
            files.path.parent.chmod(0o700)
            digest = build.build(files.path)
            with patch.object(sm, 'os', files), patch.object(sm, '_RESCUE', True), \
                    patch.object(sm, '_selected', None), patch.object(sm, '_compile', side_effect=AssertionError):
                sm.use_rescue_verifier(digest)
                self.assertEqual(sm._native().iceland_cache_abi(), 1)
                for operation in ('open', 'step', 'close'):
                    self.assertTrue(callable(sm._native()['iceland_cache_' + operation]))
                self.assertEqual(sm.verify(raw, signed, anchor, 11, ident), hashlib.sha384(raw).digest())
                with self.assertRaises(ValueError):
                    sm.verify(fixtures.changed(raw, 96), signed, anchor, 11, ident)

    def test_output_is_exclusive_and_read_only(self):
        import build_verified_runtime as build
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/LIB.name
            def compile_only(root, *, rescue):
                self.assertTrue(rescue)
                lib=root/LIB.name
                lib.write_bytes(ELF)
                return lib
            with patch.object(build, '_linux_arm64', return_value=True), \
                    patch.object(sm, '_compile', side_effect=compile_only), \
                    patch.object(build, '_check_linkage') as links:
                self.assertEqual(build.build(target), PIN)
                links.assert_called_once()
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o444)
                with self.assertRaises(ValueError):
                    build.build(target)
                self.assertEqual(target.read_bytes(), ELF)


if __name__ == '__main__':
    unittest.main()
