# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 first-install target for cache_handoff. No CLI or remote entry.

Only call after verified backups, a fresh partition transaction and specific
consent for its entire published store range. authorize(fd, session, backup)
must recheck those independent prerequisites and power throughout. A blank
head, a filename or a partition label is never authorization. Cached data
may be cleared only after the loop is gone and the receiver has sealed
and rechecked every signed row. No erase ioctl, GPT writes or boot edits.
"""
from contextlib import contextmanager
import ctypes
import hashlib
import os
import re
import struct
import threading
import uuid

import cache_handoff as flow
import cache_native
import iceland_volume_loop as loop

require, fs, store = flow.require, flow.fs, flow.store
B = store.PAGE
WINDOW = 2 << 20
EMPTY = bytes(WINDOW)


def _runtime():
    verifier = flow.boot.signed_map
    require(verifier._RESCUE, 'trusted rescue environment required')
    lib = verifier._native()
    require(type(lib) is ctypes.CDLL and lib.iceland_cache_abi() == 1 and
            all(callable(lib['iceland_cache_'+name]) for name in ('open','step','close')),
            'missing trusted installation receiver')
    return lib


class _Submission:
    """Only the bound native receiver can issue writes during a synchronous step."""
    def __init__(self, lib, io, raw, proof):
        require(lib is _runtime() and io.request is None and io.cache_mounted(), 'untrusted receiver')
        self.io = io
        self.native = cache_native.Receiver(lib,io,raw,proof)
        self.sealed = None
        self.rows = memoryview(proof.index)[fs.HEADER.size:]
        self.gaps = set()
        end = 0
        for number, _ in fs.ENTRY.iter_unpack(self.rows):
            pos = number*fs.CHUNK
            if end < pos:
                self.gaps.add((end,pos-end))
            end = min(pos+fs.CHUNK,fs.END)
        if end < fs.END:
            self.gaps.add((end,fs.END-end))

    def _run(self, action, *args):
        io = self.io
        require(io.request is None and io.guard(), 'installation lease changed')
        io.request = (threading.get_ident(), action, self)
        try:
            return getattr(self.native,action)(*args)
        finally:
            io.request = None

    def put(self, first, count, data):
        require(self.sealed is None, 'already sealed')
        if first == 0:
            self.activation = data[:B]
        self.next, self.stop = first, first+count
        written = self._run('put', first,count,data)
        require(self.next == self.stop, 'missing authenticated write')
        return written

    def accepts(self, at, data):
        if self.next >= self.stop:
            return False
        number, expected = fs.ENTRY.unpack_from(self.rows, self.next*fs.ENTRY.size)
        offset = number*fs.CHUNK
        skip = 0 if number else B
        part = data if number else self.activation+data
        if (at != offset+skip or len(part) != min(fs.CHUNK,fs.END-offset)
                or hashlib.sha384(part).digest() != expected):
            return False
        self.next += 1
        return True

    def seal(self, header):
        self.io.recycle_reads()
        require(header == self.activation and self._run('seal',header) is True, 'unsealed source')
        self.sealed = header
        return True

    def finish(self, header):
        require(self.sealed is not None and header == self.sealed, 'no activation receipt')
        self.io.recycle_reads()
        return self._run('finish',header)

    def check(self):
        self.io.recycle_reads()
        return self._run('check')

    def close(self):
        self.native.close()


class _Target:
    def __init__(self, fd, held, session, backup, authorize):
        self.fd, self.held = fd, held
        self.session, self.backup, self.authorize = session, backup, authorize
        self.pid = os.getpid()
        self.target = loop._target(held, session)
        self.phase = 'new'
        self.root = None
        self.header = store.ZERO
        self.request = None

    def _submission(self, action):
        request = self.request
        if request is not None and request[:2] == (threading.get_ident(),action):
            return request[2]
        return None

    def recycle_reads(self):
        require(self.guard(), 'lost lease before readback')
        os.fsync(self.fd)
        # Advisory only. This does not establish power-loss durability.
        os.posix_fadvise(self.fd,0,fs.END,os.POSIX_FADV_DONTNEED)

    def _bound(self):
        if self.phase == 'closed' or os.getpid() != self.pid:
            return False
        loop._same(self.fd,self.held)
        return True

    def guard(self):
        if not self._bound() or self.authorize(self.fd,self.session,self.backup) is not True:
            return False
        if not self._bound() or os.pread(self.fd,B,0) != self.header:
            return False
        # The legacy discovery path deliberately refuses a published
        # unified header. After activation this descriptor is read-only
        # at the protocol level. Keep the same open description and device.
        if self.phase == 'published':
            return loop._fd(self.held)[0] == self.target[0] and self.cache_detached()
        return loop._target(self.held,self.session) == self.target

    @contextmanager
    def workspace(self):
        require(self.phase == 'new' and self.guard() and self.cache_detached(), 'not a new lease')
        try:
            with loop.workspace(self.fd, session=self.session, backup=self.backup,
                                authorize=self.authorize) as root:
                self.root, self.phase = root, 'staging'
                require(self.cache_mounted(), 'cache not attached')
                yield root
                require(self.guard() and self.cache_mounted(), 'staging lease changed')
            self.root, self.phase = None, 'detached'
            require(self.guard() and self.cache_detached(), 'cache did not detach')
        except BaseException:
            self.phase = 'closed'
            raise

    def cache_mounted(self):
        return self.phase == 'staging' and self._bound() and loop.cache_mounted(self.fd,self.root)

    def cache_detached(self):
        return self.phase in ('new','detached','published') and self._bound() and loop.cache_detached(self.fd)

    def read(self, at, n):
        require(self._bound() and not flow.overlap(at,n) and n <= fs.CHUNK and at%B == n%B == 0,
                'read outside signed data')
        return store._read(self.fd,at,n)

    def write(self, at, data):
        if (type(at) is not int or type(data) is not bytes or not self._bound() or
                not 0 < len(data) <= fs.CHUNK or at%B or len(data)%B or
                not 0 <= at < at+len(data) <= fs.END or flow.overlap(at,len(data))):
            return False
        if at:
            batch = self._submission('put')
            if (batch is None or self.authorize(self.fd,self.session,self.backup) is not True
                    or not self.cache_mounted() or not batch.accepts(at,data)):
                return False
            return os.pwrite(self.fd,data,at) == len(data)
        receipt = self._submission('finish')
        if (receipt is None or receipt.sealed != data or
                len(data) != B or self.phase != 'detached' or not self.guard() or
                not self.cache_detached()):
            return False
        present, = struct.unpack_from('<Q',data,80)
        if not 0 < present <= store.PAGES or data != store.store_header(store.PAGES,present):
            return False
        # A short or ambiguous final write consumes this lease, even on error.
        self.phase, self.header = 'published', data
        return os.pwrite(self.fd,data,0) == B

    def sync(self):
        if not self._bound():
            return False
        os.fsync(self.fd)
        return self.guard()

    def zero(self, at, n, repair):
        receipt = self._submission('finish') or self._submission('check')
        if (type(at) is not int or type(n) is not int or type(repair) is not bool or
                receipt is None or receipt.sealed is None or (at,n) not in receipt.gaps or
                not fs.CHUNK <= at < at+n <= fs.END or at % fs.CHUNK or n%B or
                (repair and (self.phase != 'detached' or not self._submission('finish'))) or
                not self.cache_detached()):
            return False
        return self._scan_gap(at,n,repair)

    def _scan_gap(self,at,n,repair):
        # No discard assumption. Check actual contents, repair only on the
        # unpublished pass and reread repairs. Stage verifies all gaps again.
        stop = at+n
        for index,pos in enumerate(range(at,stop,WINDOW)):
            if not index%32 and not (self.guard() and self.cache_detached()):
                return False
            size = min(WINDOW,stop-pos)
            empty = EMPTY[:size]
            if store._read(self.fd,pos,size) != empty:
                if (not repair or self.authorize(self.fd,self.session,self.backup) is not True
                        or not self.cache_detached() or self.phase != 'detached' or
                        os.pwrite(self.fd,empty,pos) != size or store._read(self.fd,pos,size) != empty):
                    return False
        return self.guard() and self.cache_detached()


@contextmanager
def _acquire(*, session, backup, authorize):
    require(type(session) is str and str(uuid.UUID(session)) == session and uuid.UUID(session).int and
            type(backup) is str and re.fullmatch('[0-9a-f]{64}',backup) and int(backup,16)
            and callable(authorize), 'missing fresh installation credentials')
    require((flow.START,flow.STOP) == (loop.OFFSET,loop.OFFSET+loop.LENGTH) and
            fs.END < store.STORE_BYTES == loop.MACOS_BYTES, 'inconsistent scratch layout')
    loop._preflight()
    node = loop.probe._devices()['unixnu']
    fd = os.open(loop.DEV / node.name, os.O_RDWR | os.O_CLOEXEC | os.O_EXCL | os.O_NOFOLLOW)
    try:
        held = os.dup(fd)
        try:
            io = _Target(fd,held,session,backup,authorize)
            require(io.guard() and io.cache_detached(), 'fresh target not independently authorized')
            loop._blank(fd)
            try:
                yield io
            finally:
                io.phase = 'closed'
        finally:
            os.close(held)
    finally:
        os.close(fd)


def stage_from_apple(reference, mkapfs, apfsck, *, session, backup, authorize,
                     allow_network, scope, anchor, issue, record, region='zh_CN', progress=None):
    """Trusted local worker only. Complete the store, retain stock boot."""
    flow.prerequisites(allow_network,scope,anchor,issue,record,region)
    lib = _runtime()
    import iceland_volume_cache as cache
    require(hasattr(os,'posix_fadvise') and hasattr(os,'POSIX_FADV_DONTNEED'), 'Linux IO required')
    cache._preflight(reference,mkapfs)
    cache.prep.volume.check_tool(apfsck,'apfsck')
    with _acquire(session=session,backup=backup,authorize=authorize) as io:
        def source():
            return flow.from_apple(io.workspace, reference, mkapfs, apfsck,
                                   allow_network=True, scope=scope, anchor=anchor, issue=issue,
                                   record=record, region=region, progress=progress)
        return flow.transfer(source, io, lib, receiver=_Submission, progress=progress)
