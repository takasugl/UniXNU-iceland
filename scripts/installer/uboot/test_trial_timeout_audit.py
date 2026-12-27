# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests. Optional ICE_TRIAL_NATIVE and ICE_TRIAL_KERNEL name local inputs."""
import os
from pathlib import Path
import stat
import struct
import unittest

import trial_timeout_audit as audit


def header(kind, *commands):
    data = b''.join(commands)
    return struct.pack('<8I', 0xfeedfacf, 0x100000c, 0xc0000002, kind,
                       len(commands), len(data), 0, 0) + data


def entry(off, name=b'com.apple.kernel'):
    return struct.pack('<IIQQII24s', 0x80000035, 56, 0, off, 32, 0, name)


class Structure(unittest.TestCase):
    def test_select_kernel(self):
        image = header(12, entry(88)) + header(2)
        self.assertEqual(audit._kernel(image), 88)
        for bad in (image[:87], header(12, entry(88, b'another')), header(12, entry(0)),
                    header(12, entry(88), entry(88)), header(2, entry(88)),
                    header(12, entry(88)) + header(12)):
            with self.assertRaises(ValueError):
                audit._kernel(bad)

    def test_bad_inputs(self):
        for native in (None, '', b'', bytearray(32), header(2), header(12),
                       header(2, struct.pack('<II', 2, 0)), header(2, struct.pack('<II', 25, 72))):
            with self.assertRaises(ValueError):
                audit.verify(native, b'')

    def test_branches(self):
        # BL forwards, B backwards, ADD (not a branch), BL backwards.
        code = (0x94000002, 0x17ffffff, 0x91000123, 0x97fffffd)
        self.assertEqual(audit._edges(code, 64, {64:'a', 72:'b'}),
                         [(0, 'b', True), (1, 'a', False), (3, 'a', True)])

    def test_address_reconstruction(self):
        # ADRP X16 at page 2, ADD X16,X16,#24, pointing one page backwards.
        pair = (0xf0fffff0, 0x91006210)
        self.assertEqual(audit._ref(pair, 0x2200, 0, 16, 'add'), 0x1018)
        for bad in ((0, pair[1]), (pair[0], 0), (pair[0], pair[1] ^ 32),
                    (pair[0] ^ 1, pair[1]), (pair[0], pair[1] ^ 1)):
            with self.assertRaises(ValueError):
                audit._ref(bad, 0x2200, 0, 16, 'add')


@unittest.skipUnless(os.getenv('ICE_TRIAL_NATIVE') and os.getenv('ICE_TRIAL_KERNEL'),
                     'requires locally built timed profile')
class LinkedTrial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def local(key, limit):
            p = Path(os.environ[key])
            info = p.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                raise ValueError('expected a local regular file')
            return p.read_bytes()
        cls.native = local('ICE_TRIAL_NATIVE', 32 << 20)
        cls.kernel = local('ICE_TRIAL_KERNEL', 200 << 20)

    def test_linked_pair(self):
        self.assertEqual(audit.verify(self.native, self.kernel),
                         dict(mount_timeout_seconds=900, executables_checked=2))

    def test_malformed_tables(self):
        off = audit._kernel(self.kernel)
        for blob, start in ((self.native, 0), (self.kernel, off)):
            for bad in (blob[:start+28], blob[:start+32], blob[:-1024]):
                with self.assertRaises(ValueError):
                    audit._inspect(bad, start)

    def test_wrong_calls_and_constants(self):
        for blob, base in ((self.native, 0), (self.kernel, audit._kernel(self.kernel))):
            symbols, offset, _ = audit._symbols(blob, base)
            begin = 'iceland_trial_mount_begin'
            done = 'iceland_trial_mount_done'
            # Keep symbol names, log strings and the rest of the image intact.
            for func, index in ((begin, 13), (begin, 28), (begin, 29), (begin, 38),
                                ('ice_expire', 5), ('ice_expire', 7), ('ice_expire', 10),
                                (done, 2), (done, 14), (done, 16)):
                with self.subTest(member=bool(base), func=func, index=index):
                    pos = symbols[func] + offset + index * 4
                    bad = bytearray(blob)
                    struct.pack_into('<I', bad, pos, 0xd503201f)  # NOP
                    with self.assertRaises(ValueError):
                        audit._inspect(bytes(bad), base)

    def test_timeout_wiring(self):
        symbols, offset, _ = audit._symbols(self.native, 0)
        for function, index in ((audit.BEGIN, 11), (audit.BEGIN, 32), (audit.BEGIN, 36),
                                (audit.BEGIN, 37), (audit.DONE, 15)):
            bad = bytearray(self.native)
            struct.pack_into('<I', bad, symbols[function]+offset+4*index, 0xd503201f)
            with self.subTest(function=function, index=index), self.assertRaises(ValueError):
                audit._inspect(bytes(bad), 0)

    def test_critical_edges(self):
        for blob, base in ((self.native, 0), (self.kernel, audit._kernel(self.kernel))):
            symbols, offset, starts = audit._symbols(blob, base)
            for fn, callee in (('bsd_init', audit.BEGIN), ('load_init_program', audit.DONE),
                               ('IOFindBSDRoot', audit.WAIT), ('ice_expire', audit.RESET)):
                addr = symbols[fn]
                length = min(p for p in starts if p > addr) - addr
                words = struct.unpack_from(f'<{length//4}I', blob, addr+offset)
                index = audit._edges(words, addr, {symbols[callee]: callee})[0][0]
                pc = addr + 4*index
                delta = (symbols['IOSetRecoveryBoot']-pc)//4
                bad = bytearray(blob)
                struct.pack_into('<I', bad, pc+offset, 0x94000000 | (delta & 0x3ffffff))
                with self.subTest(fn=fn, member=bool(base)), self.assertRaises(ValueError):
                    audit._inspect(bytes(bad), base)

    def test_wrong_reset(self):
        symbols, offset, starts = audit._symbols(self.native, 0)
        addr = symbols[audit.RESET]
        end = min(p for p in starts if p > addr)
        pos = self.native.index(struct.pack('<I', 0xd4000003), addr+offset, end+offset)
        bad = bytearray(self.native)
        bad[pos - 24] ^= 32  # change only the PSCI function selector
        with self.assertRaises(ValueError):
            audit.verify(bytes(bad), self.kernel)

    def test_missing_symbol(self):
        for name in (b'_bsd_init', b'_ice_timer', b'_ice_expire', b'_iceland_trial_mount_done'):
            with self.subTest(symbol=name), self.assertRaises(ValueError):
                audit._inspect(self.native.replace(name+b'\0', b'?'*len(name)+b'\0'), 0)


if __name__ == '__main__':
    unittest.main()
