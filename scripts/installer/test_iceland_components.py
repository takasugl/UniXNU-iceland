# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline release checks using only synthetic components."""
import hashlib
import os
import struct
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import iceland_components as components
from test_iceland_adt import fixture as blank_adt

CONFIG = b'''[boot]
default = "xnu"
timeout = 0
[[entry]]
id = "xnu"
type = "xnu"
path = "Payloads/kernel.macho"
initrd = "Payloads/scratch-data.img"
args = "data-persist=2"
'''
FULL = (b'version = 1\n[kits]\nautoload = false\n'
        + CONFIG.replace(b'data-persist=2', b'-no_slto_panic vsync=144 data-persist=2 debug=0x14e')
        + b'title = "UniXNU macOS (OPD2513)"\n'
        + b'[[entry]]\nid="reset"\ntitle="Restart"\ntype="action"\naction="reset"\n')


def kernel(data=b'', *, name=b'__text', extra=()):
    """One text mapping, optional empty placeholders and extra commands."""
    base = 0xfffffff007004000
    size = 4096 + len(data)
    section = struct.pack('<16s16sQQ8I', name, b'__TEXT', base + 4096, len(data),
                          4096, 0, 0, 0, 0, 0, 0, 0)
    seg = struct.pack('<II16s4Q4I', 0x19, 152, b'__TEXT', base, size, 0, size, 5, 5, 1, 0)
    commands = seg + section + b''.join(extra)
    head = struct.pack('<8I', 0xfeedfacf, 0x100000c, 2, 2, 1 + len(extra), len(commands), 0, 0)
    return (head + commands).ljust(4096, b'\0') + data


def replace_uint(data, offset, value):
    return data[:offset] + struct.pack('<I', value) + data[offset + 4:]


class ComponentTests(unittest.TestCase):
    def reject(self, name, *cases):
        for index, data in enumerate(cases):
            with self.subTest(name=name, index=index), self.assertRaises(ValueError):
                components.validate(name, data)

    def test_only_component_names_and_immutable_bytes(self):
        for name in ('', '../kernel.macho', 'sub/kernel.macho', 'KERNEL.MACHO', 'boot.img',
                     'kernel.macho.trustcache', 'kernel.macho.gpuaddon', 'scratch-data.img',
                     'installer.img', 'uefi.fd', 'BootShim.bin', 'manifest.json', None, []):
            self.reject(name, kernel())
        self.reject('unixnu.toml', None, '', bytearray(CONFIG), memoryview(CONFIG), b'')

    def test_empty_linker_placeholders_and_driver_references_are_not_payloads(self):
        empty = [struct.pack('<II16s4Q4I', 0x19, 72, name, 0, 0, 4096, 0, 1, 1, 0, 0)
                 for name in (b'__PRELINK_TEXT', b'__PRELINK_INFO', b'__PLK_DATA_CONST')]
        literals = b'DBRDISK1\0data-reset\0com.apple.filesystems.apfs\0com.apple.iokit.IOGPUFamily\0'
        for data in (kernel(literals, name=b'__cstring', extra=empty), kernel(name=b'__llvm_prf_data'),
                     replace_uint(kernel(b'code'), 8, 0)):
            self.assertIsNone(components.validate('kernel.macho', data))

    def test_reject_fat_filesets_kexts_and_malformed_macho(self):
        image = kernel(b'code')
        self.reject('kernel.macho', image[:31], image[:80], image[:4095], image + b'other',
                    replace_uint(image, 0, 0xcafebabe), replace_uint(image, 4, 0x1000007),
                    replace_uint(image, 12, 12), replace_uint(image, 12, 11),
                    replace_uint(image, 16, 0), replace_uint(image, 16, 2),
                    replace_uint(image, 20, 160), replace_uint(image, 20, 0xffffffff),
                    replace_uint(image, 32, 0x80000035), replace_uint(image, 36, 0),
                    replace_uint(image, 36, 64), replace_uint(image, 36, 160),
                    replace_uint(image, 32 + 64, 2), replace_uint(image, 32 + 48, 4095),
                    replace_uint(image, 32 + 72 + 48, 4097),
                    kernel(extra=[struct.pack('<II24x', 0x80000035, 32)]),
                    kernel(extra=[struct.pack('<II16s4Q4I', 0x19, 72, b'__PRELINK_INFO',
                                              0, 4096, 0, 4096, 1, 1, 0, 0)]))

    def test_reject_embedded_payloads_even_inside_mapped_sections(self):
        for marker in (kernel(b'nested'), replace_uint(kernel(b'kc'), 12, 12),
                       b'com.apple.driver.AppleMobileFileIntegrity', b'com.apple.kext.CoreTrust',
                       b'IOGPUFamily.kext/Contents/MacOS/IOGPUFamily',
                       b'<key>_PrelinkInfoDictionary</key>', b'libclang_rt.cc_kext',
                       b'LLVM_PROFILE_FILE', b'___llvm_profile_register_function',
                       b'lprofGetHostName', b'DBRDISK1', b'DBRDISK1\x01\0\0\0' + bytes(32)):
            with self.subTest(marker=marker[:32]):
                self.reject('kernel.macho', kernel(marker), kernel(marker, name=b'__cstring'))
        for name in (b'__llvm_prf_data', b'__firmware'):
            self.reject('kernel.macho', kernel(b'payload', name=name))

    def test_adt_must_be_a_template(self):
        adt = blank_adt()
        self.reject('kernel.macho.adt', adt)
        with patch.object(components.iceland_adt, 'PUBLIC_SHA256', {hashlib.sha256(adt).hexdigest()}):
            self.assertIsNone(components.validate('kernel.macho.adt', adt))
        self.reject('kernel.macho.adt', adt[:-1] + b'X', adt + bytes(4), b'\0')

    def test_no_home_directory_or_secret_markers(self):
        for marker in (b'/Users/', b'/home/', b'/.ssh/', b'-----BEGIN ', b'github_' b'pat_'):
            self.reject('kernel.macho', kernel(marker + b'example/code.c\0', name=b'__cstring'))
            self.reject('unixnu.toml', FULL.replace(b'Restart', marker + b'example'))

    def test_config_shape_and_size(self):
        for data in CONFIG, FULL:
            self.assertIsNone(components.validate('unixnu.toml', data))
        self.reject('unixnu.toml', b'\xff', b'[[', CONFIG.replace(b'2', b'1'),
                    CONFIG.replace(b'data-persist=2', b'data-persist=2 data-reset=1'),
                    CONFIG + b'payload="hidden"\n', b'[other]\n' + CONFIG,
                    FULL.replace(b'autoload = false', b'autoload = true'),
                    FULL.replace(b'Restart', b'A' * 500), FULL.replace(b'reset', b'unknown'),
                    FULL.replace(b'debug=0x14e', b'test=' + b'A' * 1000),
                    CONFIG + b'#' + b'A' * 2000, CONFIG + b' ' * 65536)

    def test_shim_must_match_the_288_byte_iceland_layout(self):
        # Only a synthetic header and epilogue. No machine image included.
        head = struct.pack('<IIQQ32x4s4x', 0x10000901, 0x1400000f, 0xa7100000,
                           (203 << 20) + 288, b'ARMd')
        shim = head + struct.pack('<I', 0xd503201f) * 52 + struct.pack(
            '<4I', 0xd61f00a0, 0x14000000, 0xd503201f, 0xd503201f)
        self.assertIsNone(components.validate('BootShim', shim))
        self.reject('BootShim', bytes(288), shim[:-1], shim + b'\0', head + bytes(224),
                    *(replace_uint(shim, p, 1) for p in (0, 4, 8, 16, 24, 56, 60, 272)))


class FolderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name) / 'components'
        self.folder.mkdir()
        self.expected = {'unixnu.toml': CONFIG}
        self.file = self.folder / 'unixnu.toml'
        self.file.write_bytes(CONFIG)

    def reject(self, *, folder=None, expected=None):
        with self.assertRaises(ValueError):
            components.validate_release(self.folder if folder is None else folder,
                                        self.expected if expected is None else expected)

    def test_exact_nonempty_subsets_only(self):
        self.enterContext(patch.object(components.iceland_adt, 'PUBLIC_SHA256',
                                       {hashlib.sha256(blank_adt()).hexdigest()}))
        self.assertIsNone(components.validate_release(self.folder, self.expected))
        self.reject(expected={'unixnu.toml': FULL})
        self.reject(expected={'unixnu.toml': CONFIG.replace(b'xnu', b'XNU')})
        self.reject(expected={'unixnu.toml': CONFIG, 'kernel.macho': kernel()})
        self.reject(expected={'unixnu.toml': bytearray(CONFIG)})
        self.file.unlink()
        self.reject(expected={})
        self.reject(folder=self.file)
        self.file.write_bytes(b'bad')
        self.reject(expected={'unixnu.toml': b'bad'})
        self.file.unlink()
        for name in ('kernel.macho', 'kernel.macho.adt'):
            self.expected.pop('unixnu.toml', None)
            self.expected[name] = kernel(b'code') if name == 'kernel.macho' else blank_adt()
            (self.folder / name).write_bytes(self.expected[name])
            components.validate_release(self.folder, self.expected)
        (self.folder / 'disk.img').write_bytes(b'x')
        self.reject(expected={**self.expected, 'disk.img': b'x'})

    def test_even_hidden_or_nested_extra_entries_are_refused(self):
        extra = self.folder / '.DS_Store'
        extra.touch()
        self.reject()
        extra.unlink()
        extra.mkdir()
        self.reject()

    def test_no_directory_symlink_linked_files_or_non_regular_files(self):
        alias = self.folder.parent / 'alias'
        alias.symlink_to(self.folder, target_is_directory=True)
        self.reject(folder=alias)
        outside = self.folder.parent / 'outside'
        os.link(self.file, outside)
        self.reject()
        self.file.unlink()
        self.file.symlink_to(outside)
        self.reject()
        self.file.unlink()
        os.mkfifo(self.file)
        self.reject()
        self.file.unlink()
        self.file.mkdir()
        self.reject()


if __name__ == '__main__':
    unittest.main()
