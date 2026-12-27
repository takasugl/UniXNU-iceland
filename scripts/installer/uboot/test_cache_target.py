# SPDX-License-Identifier: BSD-2-Clause-Patent
"""All OS operations replaced with synthetic data. No block devices."""
from contextlib import contextmanager
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import cache_target as t


class Partition(unittest.TestCase):
    def setUp(self):
        self.data = {}
        self.allowed = True
        self.mount = False
        self.calls = []
        self.fd = 301
        self.identity = 'a' * 64
        self.user = dict(session='bb1eb9e8-b4eb-42ef-83c4-125a56ef1d60',
                         backup=self.identity, authorize=self.authorize)
        owner = self

        @contextmanager
        def workspace(fd, **kw):
            self.assertEqual((fd,kw),(self.fd,self.user))
            owner.mount = True
            yield Path('/private/unused')
            owner.mount = False

        def read(fd, n, pos):
            self.assertEqual(fd,self.fd)
            return self.data.get(pos, bytes(n))[:n]

        def write(fd, blob, pos):
            self.assertEqual(fd,self.fd)
            self.calls.append((pos,len(blob)))
            self.data[pos] = blob
            return len(blob)

        for key,value in dict(_target=lambda *a:(77,'bound'), _fd=lambda fd:(77,22), _same=lambda *a:None,
                              cache_mounted=lambda fd,root:self.mount, cache_detached=lambda fd:not self.mount,
                              workspace=workspace, _preflight=lambda:None, _blank=lambda *a:None).items():
            self.enterContext(patch.object(t.loop,key,value))
        self.enterContext(patch.object(t.loop.probe,'_devices',return_value={'unixnu':Path('/sys/class/block/sda16')}))
        self.fd_open = self.enterContext(patch.object(t.os,'open',return_value=self.fd))
        for key,value in dict(dup=lambda fd:302,close=lambda fd:None,pread=read,pwrite=write,fsync=lambda fd:None).items():
            self.enterContext(patch.object(t.os,key,value))
        self.head = t.store.store_header(t.store.PAGES,3)

    def authorize(self,fd,session,backup):
        return self.allowed and fd==self.fd and session==self.user['session'] and backup==self.identity

    def test_deny_before_access_and_after_revocation(self):
        for key,value in [('session',''),('backup','0'*64),('authorize',None)]:
            with self.assertRaises(ValueError), t._acquire(**(self.user|{key:value})):
                self.fail('invalid credentials')
        self.fd_open.assert_not_called()
        with t._acquire(**self.user) as io:
            self.assertTrue(self.fd_open.call_args.args[1] & os.O_EXCL)
            self.allowed = False
            self.assertFalse(io.guard())
            self.assertFalse(io.write(t.B,bytes(t.B)))
        self.assertFalse(io.guard())
        self.assertFalse(self.calls)

    def test_block_cache_and_unmount_order(self):
        with t._acquire(**self.user) as io:
            self.assertTrue(io.guard() and io.cache_detached())
            self.assertFalse(io.write(0,self.head))
            self.assertFalse(io.zero(t.flow.START,t.B,True))
            with io.workspace():
                self.assertTrue(io.cache_mounted() and not io.cache_detached())
                for pos in (0, t.flow.START-t.B, t.flow.STOP-t.B, t.fs.END-t.B, 513, -t.B):
                    self.assertFalse(io.write(pos,bytes(2*t.B)))
                self.assertFalse(io.write(t.B,b'1'*t.B))
                self.assertFalse(io.zero(t.flow.START,t.B,True))
            self.assertTrue(io.cache_detached())
            self.assertFalse(io.write(t.B,bytes(t.B)))
            self.data[t.flow.START] = b'x'*t.B
            self.assertFalse(io.zero(t.flow.START,t.B,True))
            self.assertFalse(io.zero(0,t.B,True))
            self.assertFalse(io.zero(t.fs.END,t.B,True))
            self.assertFalse(io.write(0,self.head))
        self.assertFalse(self.calls)

    def test_reject_missing_issuer_and_missing_runtime_before_access(self):
        args = dict(self.user, allow_network=True, scope=None,anchor=None,issue=None,record=None)
        with self.assertRaises(ValueError):
            t.stage_from_apple(None,None,None,**args)
        with patch.object(t.flow,'prerequisites'), patch.object(t.flow.boot.signed_map,'_RESCUE',True), \
                patch.object(t.flow.boot.signed_map,'_selected',None), self.assertRaises(ValueError):
            t.stage_from_apple(None,None,None,**args)
        self.fd_open.assert_not_called()
        self.assertFalse(self.calls)

    def test_interrupted_cache_never_reclaimed(self):
        with t._acquire(**self.user) as io:
            with self.assertRaises(InterruptedError), io.workspace():
                raise InterruptedError()
            self.mount = False
            self.assertFalse(io.guard())
            self.assertFalse(io.write(0,self.head))
            self.assertFalse(io.zero(t.flow.START,t.B,True))
            with self.assertRaises(ValueError), io.workspace():
                self.fail('retry after failure')
        self.assertFalse(self.calls)

    def test_unknown_header_and_wrong_target_fail(self):
        self.data[0] = self.head
        with self.assertRaises(ValueError),t._acquire(**self.user):
            self.fail('existing store')
        self.data.clear()
        self.allowed = False
        with self.assertRaises(ValueError),t._acquire(**self.user):
            self.fail('missing approval')
        self.assertFalse(self.calls)


if __name__ == '__main__':
    unittest.main()
