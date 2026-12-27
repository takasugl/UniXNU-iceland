# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synchronous, authenticated receiver for a newly acquired OPD2513 target.

Supply a trusted, already loaded ctypes.CDLL and an independently authorized
IO session. This binding neither selects paths nor establishes disk ownership.
All IO uses partition-relative bytes. zero(..., False) must be read-only.
Keep exclusive ownership across the caller's unmount and loop detach.
"""
import ctypes as c
import threading
import weakref

import rehearse_frozen_boot as boot

_PTR, _U32, _U64, _SIZE = c.c_void_p, c.c_uint32, c.c_uint64, c.c_size_t
_CALLBACK = c.CFUNCTYPE(None, _U32, _U64, _U64, _PTR, _PTR, c.POINTER(c.c_uint8))
_GUARD, _MOUNTED, _DETACHED, _READ, _WRITE, _VERIFY, _REPAIR, _SYNC = range(1, 9)
_PUT, _SEAL, _FINISH, _CHECK = range(1, 5)


def _bind(lib, symbol, result, *args):
    # Resolve a fresh function wrapper, leaving the caller's prototypes alone.
    function = lib['iceland_cache_' + symbol]
    function.argtypes = list(args)
    function.restype = result
    return function


def _callback(io):
    guard, mounted, detached = io.guard, io.cache_mounted, io.cache_detached
    read, write, zero, sync = io.read, io.write, io.zero, io.sync
    if not all(map(callable, (guard, mounted, detached, read, write, zero, sync))):
        raise ValueError('missing IO operation')
    predicates = {_GUARD: guard, _MOUNTED: mounted, _DETACHED: detached, _SYNC: sync}

    @_CALLBACK
    def invoke(op, at, size, out, src, result):
        try:
            if op in predicates:
                value = predicates[op]()
            elif op == _READ:
                data = read(at, size)
                if type(data) is not bytes or len(data) != size:
                    return
                c.memmove(out, data, size)
                value = True
            elif op == _WRITE:
                value = write(at, c.string_at(src, size))
            elif op in (_VERIFY, _REPAIR):
                value = zero(at, size, op == _REPAIR)
            else:
                return
            if type(value) is bool:
                result[0] = 1 if value else 2
        except BaseException:
            # Exceptions cannot propagate through ctypes callbacks. The
            # native side treats a missing result as a permanent failure.
            return

    return invoke


class Receiver:
    """Fail closed after the first invalid operation. close() is idempotent."""

    def __init__(self, lib, io, raw, proof):
        if hasattr(self, '_lock') or type(lib) is not c.CDLL or not lib._name or not lib._handle:
            raise ValueError('expected a preloaded, named, trusted receiver library')
        self._lock = threading.Lock()
        try:
            if (type(proof) is not boot.Proof or type(proof.scope) is not boot.signed.Scope or
                    type(proof.scope.anchor_sha256) is not str):
                raise ValueError('expected explicit anchor digest and installation scope')
            pin, digest = boot.verify(raw, proof)
            if proof.xid != proof.scope.minimum_xid:
                raise ValueError('exact physical checkpoint required')
            if _bind(lib, 'abi', _U32)() != 1:
                raise ValueError('unsupported receiver ABI')
            start = _bind(lib, 'open', _PTR, _PTR, _SIZE, _PTR, _SIZE, _U64, _U64, _CALLBACK)
            self._step = _bind(lib, 'step', c.c_int, _PTR, _U32, _SIZE, _SIZE, _PTR, _SIZE)
            release = _bind(lib, 'close', None, _PTR)
            self._callback = _callback(io)
            # Keep the bytes and their ctypes pointer alive across the whole
            # transfer. There is no string decoding or implicit terminator.
            self._index = c.c_char_p(proof.index)
            pins = digest + pin + proof.scope.container.bytes
            self._handle = start(self._index, len(proof.index), pins, len(pins),
                                 proof.scope.generation, proof.xid, self._callback)
            if not self._handle:
                raise ValueError('native rejection of physical inventory or cache interval')
            self._release = weakref.finalize(self, release, self._handle)
            # Never free a session still running on a daemon thread at exit.
            self._release.atexit = False
        except ValueError:
            raise
        except Exception:
            raise ValueError('cannot initialize authenticated receiver') from None

    def __copy__(self):
        raise ValueError('receiver is single-owner')

    def __deepcopy__(self, memo):
        raise ValueError('receiver is single-owner')

    def _drop(self):
        if self._handle:
            self._release()
            self._handle = self._callback = self._index = None

    def close(self):
        if not self._lock.acquire(blocking=False):
            raise ValueError('receiver busy')
        try:
            self._drop()
        finally:
            self._lock.release()

    def _run(self, command, data=None, first=0, count=0):
        if not self._lock.acquire(blocking=False):
            raise ValueError('receiver busy')
        try:
            if not self._handle:
                raise ValueError('receiver closed')
            if command == _PUT:
                if not (type(first) is int and 0 <= first < boot.fs.CHUNKS and
                        type(count) is int and 1 <= count <= 1024 and
                        first + count <= boot.fs.CHUNKS and type(data) is bytes and
                        0 < len(data) <= count * boot.fs.CHUNK):
                    raise ValueError('invalid transfer batch')
            elif command != _CHECK and (type(data) is not bytes or len(data) != 4096):
                raise ValueError('invalid activation page')
            size = 0 if data is None else len(data)
            if self._step(self._handle, command, first, count, data, size) != 1:
                raise ValueError('receiver rejected operation')
            return size if command == _PUT else True
        except BaseException as exc:
            self._drop()
            if isinstance(exc, ValueError) or not isinstance(exc, Exception):
                raise
            raise ValueError('receiver failure') from None
        finally:
            self._lock.release()

    def put(self, first: int, count: int, data: bytes) -> int:
        """Receipt includes the withheld activation page in the first batch."""
        return self._run(_PUT, data, first, count)

    def seal(self, header: bytes) -> bool:
        return self._run(_SEAL, header)

    def finish(self, header: bytes) -> bool:
        return self._run(_FINISH, header)

    def check(self) -> bool:
        return self._run(_CHECK)
