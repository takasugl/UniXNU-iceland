# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Full signed cache handoff to an anonymous sparse LUN, never a device."""
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import cache_handoff as flow
import cache_target
import frozen_stage as stage
import test_frozen_stage as fixtures

B, ROOT, STOP = stage.B, stage.START, stage.END
fs, store, require = flow.fs, flow.store, flow.require


def compile_library(folder):
    lib = Path(folder)/'receiver.so'
    require(not os.path.lexists(lib), 'choose a fresh private build directory')
    shared = ['-dynamiclib'] if sys.platform == 'darwin' else ['-shared','-lcrypto']
    subprocess.run(['c++','-std=c++20','-O2','-Wall','-Wextra','-Werror','-fPIC',
                    '-fno-exceptions','-fno-rtti',Path(__file__).resolve().with_name('cache_native.cpp'),
                    *shared,'-o',lib], cwd=folder, check=True, timeout=60)
    return ctypes.CDLL(str(lib))


class Target:
    """Represent a mounted cache by markers. The input file stays off the simulated LUN."""
    def __init__(self, fd, fault=None):
        stage._target(fd)
        self.fd = fd
        self.fault = fault
        self.mounted = False
        self.live = True
        self.activated = self.cleaned = False
        self.markers = (flow.START, flow.STOP-B)
        self.sentinels = {pos: os.urandom(B) for pos in
                          (0,stage.gpt.USER_OFFSET,stage.local.CACHE,ROOT-B,STOP,stage.gpt.BACKUP_OFFSET)}
        for pos,data in self.sentinels.items():
            stage._write(fd, pos, data)

    def guard(self):
        stage._target(self.fd)
        return self.live and all(store._read(self.fd,k,B)==v for k,v in self.sentinels.items())

    def cache_mounted(self):
        return self.mounted

    def cache_detached(self):
        return not self.mounted

    def sync(self):
        os.fsync(self.fd)
        return not (self.activated and self.fault == 'sync')

    def read(self, at, n):
        require(not flow.overlap(at,n) and n <= fs.CHUNK, 'read into scratch or across boundary')
        return store._read(self.fd, ROOT+at, n)

    def write(self, at, data):
        require(not flow.overlap(at,len(data)) and not self.activated, 'out of bounds or published')
        if at == 0:
            require(self.cleaned and not self.mounted and len(data)==B, 'early publication')
            self.activated = True
        else:
            require(self.mounted, 'payload after detach')
        return stage._write(self.fd, ROOT+at, data) == len(data)

    def zero(self, at, n, repair):
        require(not self.mounted and fs.CHUNK <= at < at+n <= fs.END, 'invalid gap')
        if repair and self.fault == 'gap':
            return False
        for first,end in list(store._extents(self.fd, ROOT+at, ROOT+at+n)):
            for k in range(first,end,fs.CHUNK):
                size = min(end-k,fs.CHUNK)
                if repair:
                    stage._write(self.fd,k,fs.ZERO[:size])
                elif store._read(self.fd,k,size)!=fs.ZERO[:size]:
                    return False
        if repair and flow.overlap(at,n):
            self.cleaned = True
        return True

    @contextmanager
    def acquire(self, source, raw, proof):
        require(self.guard() and self.read(0,B)==store.ZERO, 'unexpected active head')
        self.mounted = True
        for k in self.markers:
            stage._write(self.fd,ROOT+k,b'C'*B)
        try:
            yield source, raw, proof
        finally:
            for k in self.markers:
                require(store._read(self.fd,ROOT+k,B)==b'C'*B, 'cache overwritten before detach')
            self.mounted = False
        if self.fault == 'detach':
            raise InterruptedError()
        if self.fault == 'late-change':
            stage._write(self.fd, ROOT+B, b'z'*B)
        if self.fault == 'changed-lease':
            self.live = False


def run(scratch, source, raw, proof, lib, progress=None, fault=None):
    scratch = Path(scratch).resolve(strict=True)
    require(scratch.is_dir() and not scratch.stat().st_mode & 0o077 and
            not any((p/'.git').exists() for p in (scratch,*scratch.parents)), 'private scratch required')
    with tempfile.TemporaryFile(dir=scratch) as tmp:
        fd = tmp.fileno()
        os.ftruncate(fd,stage.gpt.DISK_BYTES)
        io = Target(fd, fault)
        def acquire():
            return io.acquire(source,raw,proof)
        try:
            result = flow.transfer(acquire, io, lib, progress=progress)
        except (InterruptedError,ValueError):
            if fault == 'sync':
                require(io.activated, 'expected ambiguous activation')
            else:
                require(not io.activated and io.read(0,B)==store.ZERO, 'premature activation')
            if fault in ('detach','late-change','changed-lease'):
                require(not io.cleaned, 'cache lost before target checks')
            raise
        require(io.guard() and io.activated and io.cleaned and not io.mounted, 'incomplete transfer')
        for k in io.markers:
            require(store._read(fd, ROOT+k,B) == store.ZERO, 'cache data left behind')
        stage._inventory(fd, proof.index, io.read(0,B), True)
        return dict(result, simulated_lun=True, device_tested=False)


class CacheInstall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p = fixtures.Placement
        p.setUpClass()
        cls.addClassCleanup(p.doClassCleanups)
        cls.args = (p.scratch,p.source,p.raw,p.proof,compile_library(p.scratch))

    def test_real_receiver_anonymous_destination(self):
        res = run(*self.args)
        self.assertTrue(res['store_checked'] and not res['boot_authorized'] and not res['device_tested'])

    def test_worker_restricts_writes_to_native_steps(self):
        scratch,source,raw,proof,lib = self.args
        owner = self
        class Worker(cache_target._Target):
            def __init__(self, fd, fault):
                self.fd, self.fault = fd, fault
                self.phase, self.header, self.request = 'new', store.ZERO, None
                self.session = self.backup = None
                self.readbacks = []
                self.authorize = lambda *_: not (self.request and self.fault == self.request[1])

            def guard(self):
                return self._bound() and self.authorize() and os.pread(self.fd,B,0) == self.header

            def _bound(self):
                return self.phase != 'closed'

            def recycle_reads(self):
                os.fsync(self.fd)
                self.readbacks.append(self.phase)

            def cache_mounted(self):
                return self.phase == 'staging'

            def cache_detached(self):
                return self.phase in ('new','detached','published')

            def _scan_gap(self, at, n, repair):
                # Sparse fixture. The real target reads every byte.
                return next(store._chunks(self.fd,at,at+n), None) is None

            @contextmanager
            def acquire(self):
                self.phase = 'staging'
                owner.assertFalse(self.write(B,bytes(B)))
                yield source, raw, proof
                self.phase = 'detached'
                owner.assertFalse(self.zero(flow.START,B,True))
                owner.assertFalse(self.write(0,os.pread(self.fd,B,0)))

        for fault in ('put','finish',None):
            with self.subTest(fault=fault), tempfile.TemporaryFile(dir=scratch) as f, \
                    patch.object(cache_target,'_runtime',return_value=lib):
                os.ftruncate(f.fileno(),store.STORE_BYTES)
                io = Worker(f.fileno(),fault)
                def transfer():
                    return flow.transfer(io.acquire,io,lib,receiver=cache_target._Submission)
                if fault:
                    with self.assertRaises(ValueError):
                        transfer()
                    self.assertEqual(io.read(0,B),store.ZERO)
                else:
                    self.assertTrue(transfer()['store_checked'])
                    self.assertEqual(io.readbacks,['staging','detached','published'])
                    self.assertNotEqual(io.read(0,B),store.ZERO)
                self.assertIsNone(io.request)
                self.assertFalse(io.write(0,io.header))

    def test_late_faults(self):
        for fault in ('detach','changed-lease','late-change','gap','sync'):
            with self.subTest(fault=fault), self.assertRaises((ValueError,InterruptedError)):
                run(*self.args, fault=fault)


if __name__ == '__main__':
    unittest.main()
