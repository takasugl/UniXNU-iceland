# SPDX-License-Identifier: GPL-2.0-or-later
"""Ephemeral keys and RAM-only callbacks. No VM, device or private inputs."""
import ctypes as ct
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

import volatile_loader as trial
import test_frozen_gate as tests

gate, volume, adt, h = tests.gate, tests.volume, tests.adt, tests.adt.h
digest = gate.fb.digest
HERE = Path(__file__).resolve().parent


class Pair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.path = Path(tmp.name)/'store'
        synthetic = volume.fixtures.synthetic

        def fixture(path):
            synthetic(path)
            with path.open('r+b') as out:
                out.write(gate.store.store_header(gate.store.PAGES, 5))
                out.seek(gate.store.PAYLOAD_OFFSET + 256*4096 + 32)
                out.write(struct.pack('<4sIQ', b'NXSB', 4096, 262144))

        fixture(cls.path)
        with patch.object(volume.fixtures, 'synthetic', fixture):
            files, proof, pins, native = volume.volatile_fixture()
        esp, _, _ = volume.esp.assemble_volatile(files, proof, pins, native=native, native_sha256=digest(native))
        donor = files['kernel.macho.adt'].replace(adt.CHIP, adt.CHIP[:36]+adt.UID)
        donor = donor.replace(adt.RANDOM, adt.RANDOM[:36]+adt.SEED)
        cls.kw = dict(files=files, proof=proof, pins=pins, native=native, native_pin=digest(native),
                      esp=esp, esp_pin=digest(esp), donor=donor, donor_pin=digest(donor))
        cls.flags = dict(ICELAND_FIRST_ADT='TRUE', ICELAND_FIRST_CHIP_OFFSET=str(esp.index(adt.CHIP)+36),
                         ICELAND_FIRST_SEED_OFFSET=str(esp.index(adt.RANDOM)+36),
                         ICELAND_SHIM_BOOT_BYTES=str(len(esp)), ICELAND_SHIM_BOOT_CRC32=f'{zlib.crc32(esp):#010x}')

    def test_screen_log_requires_explicit_pairing(self):
        kw = self.kw
        v = volume.esp
        cfg = kw['files'][v.CONFIG]
        quiet = v._volatile_config(cfg)
        text = v._volatile_config(cfg, screen_log=True)
        self.assertEqual(text, quiet.replace(b'apfs-boot-shim=0', b'apfs-boot-shim=0 vc-text=1'))
        for arg in (b' vc-text=0', b' vc-text=1', b' vc-text', b' ' + b'x'*1010):
            with self.subTest(arg=arg[:20]), self.assertRaises(ValueError):
                v._volatile_config(cfg.replace(b'data-persist=2', b'data-persist=2'+arg), screen_log=True)
        with self.assertRaises(ValueError):
            v._volatile_config(cfg, screen_log=1)
        disk, _, report = v.assemble_volatile(
            kw['files'], kw['proof'], kw['pins'], native=kw['native'],
            native_sha256=kw['native_pin'], screen_log=True)
        self.assertEqual(trial.fb._payload_files(memoryview(disk), first=True)[0], text)
        diag = dict(kw, esp=disk, esp_pin=digest(disk))
        with self.assertRaisesRegex(ValueError, 'unmatched'):
            trial.verify(**diag)
        flags, page = trial.verify(**diag, screen_log=True)
        self.assertEqual(page, adt.IMAGE)
        self.assertEqual(flags['ICELAND_SHIM_BOOT_CRC32'], f"0x{report['esp_crc32']:08x}")
        self.assertFalse(report['persistent_writes'])
        self.assertFalse(report['boot_authorized'])

    def test_two_signed_tables_and_real_source_required(self):
        self.assertEqual(trial.verify(**self.kw), (self.flags, adt.IMAGE))
        proof = self.kw['proof']
        signed = proof.signed
        for field in ('manifest', 'index_manifest', 'anchor', 'index'):
            change = signed._replace(**{field: getattr(signed, field)[:-1]})
            with self.subTest(field=field), self.assertRaises(ValueError):
                trial.verify(**(self.kw | dict(proof=proof._replace(signed=change))))
        with self.assertRaisesRegex(ValueError, 'volatile'):
            gate.defines(proof.mapping, signed, self.kw['esp'], self.kw['esp_pin'],
                         self.kw['pins'].files['kernel.macho'])

    def test_placeholder_or_unmatched_source_fails(self):
        for key in ('donor_pin', 'native_pin', 'esp_pin'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                trial.verify(**(self.kw | {key: 'a'*64}))
        for bad in (self.kw['donor']+b'junk', self.kw['files']['kernel.macho.adt'],
                    self.kw['donor'].replace(adt.UID, bytes(8)), self.kw['donor'].replace(adt.SEED, bytes(256))):
            with self.assertRaises(ValueError):
                trial.verify(**(self.kw | dict(donor=bad, donor_pin=digest(bad))))
        esp = self.kw['esp'].replace(b'trust cache', b'wrong bytes')
        with self.assertRaises(ValueError):
            trial.verify(**(self.kw | dict(esp=esp, esp_pin=digest(esp))))

    def test_matched_firmware_and_changed_store(self):
        raw = b''.join((*tests.fat.headers(), self.kw['esp']))
        packed = tests.member(raw)
        kw = self.kw | dict(raw_pin=digest(raw), packed_pin=digest(packed), packed=packed, flags=self.flags)
        measurements, samples, identity = trial.pair(self.path, **kw)
        self.assertEqual(measurements, list(map(h.sha, samples)))
        self.assertEqual(identity, adt.IMAGE)
        serial_pin = digest(b'test0123')
        source, package, again = trial.sources(self.path, serial_pin=serial_pin, **kw)
        self.assertEqual(again, samples)
        self.assertEqual(package, packed + identity)
        self.assertIn(trial.body(), source)
        self.assertNotIn('test0123', source)
        self.assertNotIn('iceland_menu', source)
        self.assertNotIn('boot_b', source)
        for changes in (dict(flags={}), dict(raw_pin=digest(packed)),
                        dict(packed=packed+b'X', packed_pin=digest(packed+b'X'))):
            with self.assertRaises(ValueError):
                trial.pair(self.path, **(kw | changes))
        with self.path.open('r+b') as f:
            f.seek(8192)
            f.write(b'x')
            f.flush()
            with self.assertRaisesRegex(ValueError, 'metadata chunk'):
                trial.pair(self.path, **kw)


MOCK = r'''
static int mock_failure;
static const char *env_get(const char *key) {
    if (!strcmp(key, "abl_slot_arg")) return mock_failure == 7 ? "ice.abl_slot=a" : "ice.abl_slot=b";
    if (!strcmp(key, "abl_unlock_arg")) return mock_failure == 8 ? NULL : "ice.abl_unlocked=1";
    return mock_failure == 9 ? "charger" : "normal";
}
static const void *get_field(const void *p, int node, const char *prop, int *len) {
    const char *model = "Qualcomm Technologies, Inc. Canoe MTP,iceland-O";
    const char *s = !strcmp(prop, "model") ? (mock_failure == 10 ? "other" : model) : mock_args;
    *len = strlen(s) + 1;
    return s;
}
#define fdt_getprop get_field
static int scsi_scan(bool verbose) {return mock_failure == 13;}
static int lookup(const char *bus, const char *name, struct blk_desc **dev, struct disk_partition *part) {
    if (chain_find_part(bus,name,dev,part)) return 1;
    (*dev)->lun = mock_failure == 11;
    (*dev)->lba = 124444672ULL - (mock_failure == 12);
    return 0;
}
#define chain_find_part lookup
static int checked_area(ulong address, ulong size) {
    if (address == 0xa7100000 && size == 3 * SZ_1M) return mock_failure != 14;
    if (address == 0xab800000 && size == 200 * SZ_1M) return mock_failure != 15;
    return iceland_buffer_ok(address,size);
}
#define iceland_buffer_ok checked_area
#define puts(msg) ((void)0)
static void hang(void) {}
static const u8 *ice_package;
static u8 packed_sha[32], raw_sha[32], identity_sha[32], serial_sha[32];
static ulong ICELAND_PACKED;
#include "trial.inc"
int launch(ulong (*transfer)(int, u64, ulong, void *), int fault, const u8 *package,
           ulong length, const u8 *hashes, const char *args) {
    io = transfer;
    failure = mock_failure = fault;
    launched = 0;
    last_slot = 8;
    mock_args = args;
    ice_package = package;
    ICELAND_PACKED = length;
    memcpy(packed_sha, hashes, 32);
    memcpy(raw_sha, hashes+32, 32);
    memcpy(identity_sha, hashes+64, 32);
    memcpy(serial_sha, hashes+96, 32);
    if (setjmp(booted)) return launched;
    ice_volatile(NULL, 0, 1, NULL);
    return 0;
}
const u8 *result(void) { return dst_area; }
'''


def exercise(pins, samples, packed, raw, page, serial):
    """Compile the generated command and exercise the same C body as U-Boot."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = (HERE/'host_maint.c').read_text().split('#include "maint.inc"')[0]
        src = src.replace('struct blk_desc { ulong blksz;', 'struct blk_desc { ulong blksz, lun, lba;')
        (root/'host.c').write_text(src + MOCK)
        (root/'trial.inc').write_text(gate.constants(pins)+trial.body())
        libs = [] if sys.platform == 'darwin' else ['-lcrypto']
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-parameter', '-Wno-unused-function', '-Wno-unused-variable',
                        '-shared', '-fPIC', root/'host.c', '-lz', *libs, '-o', root/'trial.so'],
                       check=True, timeout=60)
        lib = ct.CDLL(str(root/'trial.so'))
        lib.launch.argtypes = [h.IO, ct.c_int, ct.c_char_p, ct.c_ulong, ct.c_char_p, ct.c_char_p]
        lib.result.restype = ct.c_void_p
        sequence = [(h.START+a, n) for a, n in gate.spans()]
        table = dict(zip(sequence, samples, strict=True))
        args = b'console=tty0 oplusboot.serialno='+serial+b' mode=test'
        hashes = b''.join(h.sha(data) for data in (packed, raw, page, serial))
        package = packed+page
        calls = []
        failures = []

        def run(fault=0, bootargs=args, inputs=package, expected=hashes, stop=None):
            calls.clear()

            def read(write, at, n, target):
                src = table.get((at, n))
                if write or src is None:
                    failures.append((write, at, n))
                    return 0
                calls.append((at, n))
                if stop == len(calls):
                    return 0
                ct.memmove(target, src, len(src))
                return n

            return lib.launch(h.IO(read), fault, inputs, len(packed), expected, bootargs)

        for fault in range(1, 16):
            if run(fault) or (fault >= 7 and calls):
                raise AssertionError('invalid board/partition accepted')
        for bad in (b'', args+b' oplusboot.serialno='+serial, args.replace(serial, b'wrong')):
            if run(bootargs=bad) or calls:
                raise AssertionError('wrong device accepted')
        for pos in (0, 32, 64, 96):
            if run(expected=hashes[:pos]+bytes(32)+hashes[pos+32:]):
                raise AssertionError('wrong pin accepted')
        if run(stop=1) or run(stop=78) or run(stop=156) or run() != 8 or calls != sequence*2 or failures:
            raise AssertionError('bad UFS read or unexpected handoff')
        expected = bytearray(raw)
        for name, data in ((adt.CHIP, page[8:16]), (adt.RANDOM, page[16:272])):
            offset = expected.index(name, adt.ESP)+36
            expected[offset:offset+len(data)] = data
        result = (ct.c_ubyte * len(raw)).from_address(lib.result())
        if h.sha(result) != h.sha(expected):
            raise AssertionError('wrong handoff bytes')
        return len(calls)


class Command(unittest.TestCase):
    def test_checked_handoff(self):
        samples = [bytes([i+1])*(4096*n) for i, (_, n) in enumerate(gate.spans())]
        raw = bytearray(zlib.decompress(h.fake_boot(1)[h.BLOCK:], 31))
        raw[adt.A:adt.A+len(adt.CHIP)] = adt.CHIP
        raw[adt.B:adt.B+len(adt.RANDOM)] = adt.RANDOM
        self.assertEqual(exercise(list(map(h.sha, samples)), samples, tests.member(raw), raw,
                                  adt.IMAGE, b'test0123'), 156)

    def test_isolated_command(self):
        src = trial.body()+trial.ENV
        for banned in ('blk_dwrite', 'ICE_TAIL', 'boot_a', 'boot_b', 'bootloader', 'run fastboot',
                       'SHNGROOT', 'ice_rescue', 'ice_next', 'ice_first_adt', 'saveenv'):
            self.assertNotIn(banned, src)
        self.assertEqual(src.count('armv8_switch_to_el2('), 1)
        self.assertNotIn('armv8_switch_to_el2', gate.diagnostic())

    def test_android_roundtrip_and_wrong_profile(self):
        package = b'x'*2048+adt.IMAGE
        blob = bytearray(1 << 20)
        struct.pack_into('<QQ', blob, 8, 0, len(blob)+4096)
        blob[56:60] = b'ARM\x64'
        blob.extend(b'\0'.join(trial.ENV.encode().splitlines())+b'\0ice.abl_unlocked=1\0ice.abl_slot=b\0')
        blob[4096:4096+len(package)] = package
        loader = bytes(blob)
        image = trial.android(loader, digest(loader), package)
        self.assertEqual(image[:8], b'ANDROID!')
        self.assertEqual(struct.unpack_from('<I', image, 40)[0], 4)
        self.assertEqual(trial.readback(image, digest(loader)), loader)
        for bad in (image[:-1], image+bytes(4096), image[:12]+b'x'+image[13:], image[:-1]+b'x'):
            with self.assertRaises(ValueError):
                trial.readback(bad, digest(loader))
        for bad in (loader.replace(b'bootdelay=-2', b'bootdelay=20'), loader+b'ice_next', loader[1:]):
            with self.assertRaises(ValueError):
                trial.android(bad, digest(bad), package)
        with self.assertRaises(ValueError):
            trial.android(loader, digest(loader), package+b'changed')
        with self.assertRaises(ValueError):
            trial.readback(image, '1'*64)

    def test_private_transport_rejects_unreviewed_drivers(self):
        for fn in (trial.readonly_transport, trial.readonly_scsi):
            with self.assertRaises(ValueError):
                fn('int fake;')

    def test_ufs_opcode_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/'test.c').write_text(trial.OPCODES+'\nint allowed(unsigned char op) { return ice_read(op); }')
            subprocess.run(['cc', '-std=c11', '-Werror', '-shared', '-fPIC', path/'test.c',
                            '-o', path/'test.so'], check=True)
            lib = ct.CDLL(str(path/'test.so'))
            self.assertEqual({op for op in range(256) if lib.allowed(op)}, {0, 0x12, 0x25, 0x28, 0x88, 0x9e})


if __name__ == '__main__':
    unittest.main()
