# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Generated ADTs only. No boot image, device tree dump or machine identifier."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import iceland_adt as adt

TARGETS = ((b'random-seed', bytes(256)), (b'unique-chip-id', bytes(8)))


def _node(name, props=(), children=()):
    result = struct.pack('<II', 1 + len(props), len(children))
    for key, value in ((b'name', name + b'\0'), *props):
        result += struct.pack('<32sI', key, len(value)) + value + bytes(-len(value) % 4)
    return result + b''.join(children)


def _root(*children):
    return _node(b'device-tree', children=children)


def fixture():
    """The smallest structurally valid ADT. Not an OPD2513 release candidate."""
    return _root(_node(b'chosen', TARGETS))


def _public_source(core, soc):
    """Reproduce the pin from the public UniXNU format 2 profile layers."""
    import tomllib
    from unixnu import devicetree, profiles
    board = Path(__file__).resolve().parents[2]
    config = {}
    for profile in (core / 'profiles/arch/arm64e/profile.toml', soc / 'soc.toml',
                    core / 'profiles/os/macos-27.3-26C5035r/profile.toml', board / 'board.toml'):
        config = profiles.merge(config, tomllib.loads(profile.read_text()))
    with tempfile.TemporaryDirectory() as tmp:
        hardware = Path(tmp) / 'iceland.dtb'
        subprocess.run(['dtc', '-q', '-q', '-I', 'dts', '-O', 'dtb', '-o', hardware,
                        '-i', soc / 'dts', board / 'dts/iceland.dts'], check=True)
        # A constant test value satisfies generate() and is removed before publication.
        return devicetree.generate(hardware, config, unique_chip_id='1', data=True, trust=True, addon=True)


class AdtTests(unittest.TestCase):
    def reject(self, *inputs):
        for data in inputs:
            with self.assertRaises(ValueError):
                adt.template(data)
            with self.assertRaises(ValueError):
                adt.require_template(data)

    def test_no_other_bytes_change(self):
        def tree(random, unique):
            return _node(b'device-tree', [(b'compatible', b'oneplus,opd2513\0')], [
                _node(b'chosen', [(b'random-seed', random), (b'nvram-proxy-data', b'extra'),
                                  (b'unique-chip-id', unique), (b'chip-id', struct.pack('<I', 0x6050))],
                      [_node(b'memory-map', [(b'PackedRAMDisk', bytes(16))])]),
                _node(b'arm-io', [(b'interrupt-controller', b'')])])
        expected = tree(bytes(256), bytes(8))
        for data in (tree(bytes(range(256)), b'fakeonly'), tree(bytes(256), bytes(7) + b'x'),
                     tree(b'x' + bytes(255), bytes(8))):
            with self.assertRaises(ValueError):
                adt.require_template(data)
            self.assertEqual(adt.template(data), expected)
        adt.require_template(expected)
        self.assertEqual(adt.template(expected), expected)
        adt.require_template(fixture())

    def test_wrong_node_or_path(self):
        chosen = _node(b'chosen', TARGETS)
        self.reject(chosen, _node(b'wrong', children=[chosen]), _root(_node(b'chosen')),
                    _root(_node(b'other', children=[chosen])),
                    _root(_node(b'chosen', TARGETS[:1]), _node(b'other', TARGETS[1:])),
                    _root(chosen, _node(b'chosen')), _root(chosen, _node(b'other', children=[_node(b'chosen')])),
                    _root(chosen, _node(b'dup'), _node(b'dup')), _node(b'device-tree', TARGETS, [_node(b'chosen')]))

    def test_exact_properties_no_duplicate_alias_or_embedded_header(self):
        for i, (key, value) in enumerate(TARGETS):
            other = TARGETS[1 - i]
            for size in (0, len(value) - 1, len(value) + 1):
                self.reject(_root(_node(b'chosen', [(key, bytes(size)), other])))
            self.reject(_root(_node(b'chosen', [other])),
                        _root(_node(b'chosen', [*TARGETS, (key, value)])),
                        _root(_node(b'chosen', [*TARGETS, (b'blob', key.ljust(32, b'\0'))])),
                        _root(_node(b'chosen', [*TARGETS, (b'name', b'other\0')])))
        self.reject(_root(_node(b'chosen', [*TARGETS, (b'dup', b'a'), (b'dup', b'b')])))

    def test_esp_wide_count_including_unaligned_duplicates_and_wrong_lengths(self):
        valid = bytearray(b'prefix') + fixture() + b'other payload'
        adt.require_unique(memoryview(valid))
        for key, _ in TARGETS:
            bad = valid + struct.pack('<32sI', key, 1)
            with self.assertRaises(ValueError):
                adt.require_unique(memoryview(bad))
            with self.assertRaises(ValueError):
                adt.require_unique(valid.replace(key, b'?' * len(key)))

    def test_header_counts_overflow_depth_and_truncation(self):
        good = fixture()
        for end in range(len(good)):
            self.reject(good[:end])
        for index in (0, 4, 40, good.index(b'random-seed') + 32):
            self.reject(good[:index] + b'\xff'*4 + good[index+4:])
        self.reject(good + bytes(4), good + good, b'', None, bytes((1 << 20) + 4))
        deep = _node(b'leaf')
        for _ in range(18):
            deep = _node(b'next', children=[deep])
        self.reject(_root(_node(b'chosen', TARGETS), deep))

    def test_canonical_keys_names_and_padding(self):
        good = fixture()
        for start in (8, good.index(b'random-seed')):
            self.reject(good[:start] + b'k' * 32 + good[start + 32:],
                        good[:start + 30] + b'x' + good[start + 31:])
        self.reject(good.replace(b'chosen\0\0', b'chosen\0x'),
                    good.replace(b'chosen\0\0', b'chosenxx'),
                    _root(_node(b'chosen', TARGETS), _node(b'bad/name')),
                    _root(_node(b'chosen', TARGETS), _node(b'bad\0name')),
                    _root(_node(b'chosen', [*TARGETS, (b'', b'')])))

    def test_only_public_input_and_new_regular_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source, dest = base / 'original.adt', base / 'template.adt'
            private = _root(_node(b'chosen', [(b'random-seed', bytes(range(256))),
                                               (b'unique-chip-id', b'fakeonly')]))
            source.write_bytes(private)
            with self.assertRaises(ValueError):
                adt.publish(source, dest)
            self.assertFalse(dest.exists())
            with patch.object(adt, 'PUBLIC_SHA256', {hashlib.sha256(fixture()).hexdigest()}):
                alias = base / 'alias'
                alias.symlink_to(source)
                with self.assertRaises(ValueError):
                    adt.publish(alias, dest)
                adt.publish(source, dest)
                self.assertEqual(dest.read_bytes(), fixture())
                for path in (alias, source, dest):
                    with self.assertRaises((ValueError, FileExistsError)):
                        adt.publish(source, path)
                self.assertEqual(source.read_bytes(), private)
                self.assertEqual(dest.read_bytes(), fixture())

    def test_actual_public_board_and_generator(self):
        import iceland_layout
        core = iceland_layout.CORE
        soc = core.parent / 'UniXNU-sm8850-common'
        if not shutil.which('dtc') or not (soc / 'soc.toml').is_file():
            self.skipTest('requires dtc and the adjacent public UniXNU-sm8850-common checkout')
        data = _public_source(core, soc)
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'original.adt', Path(tmp) / 'template.adt'
            source.write_bytes(data)
            adt.publish(source, dest)
            self.assertEqual(source.read_bytes(), data)
            self.assertEqual(len(data), 19100)
            self.assertIn(hashlib.sha256(dest.read_bytes()).hexdigest(), adt.PUBLIC_SHA256)
            adt.require_template(dest.read_bytes())


if __name__ == '__main__':
    unittest.main()
