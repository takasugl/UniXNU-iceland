# SPDX-License-Identifier: BSD-2-Clause-Patent
"""No block devices or mount calls. Optional local test reads an isolated reference disk."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import iceland_volume as v


class VolumeTests(unittest.TestCase):
    def profile(self):
        return {kind: dict(offset=off, size=size, volumes=[
            dict(index=i, role=role, name=name, uuid=v.IDS[name],
                 group=v.DATA if role in (1, 64) else v.NONE, features=18 if role in (1, 64) else 2)
            for i, (name, role) in enumerate(v.ROLES[kind])])
            for kind, (off, size) in v.WINDOWS.items()}

    def test_300_gib_retains_backup_and_maintenance(self):
        self.assertEqual(v.DISK, 299 << 30)
        self.assertEqual(v.WINDOWS['main'], (1074790400, 319972966400))
        self.assertGreaterEqual(v.store.TAIL_BYTES, 712 << 20)
        self.assertEqual(v.DATA, v.clean.VOLUME_UUID)
        self.assertEqual(v.validate(self.profile())['data_shares_system_space'], True)

    def test_refuse_unpaired_data_and_wrong_geometry(self):
        for kind, index, field, wrong in (
            ('main', 0, 'group', v.NONE), ('main', 1, 'group', v.NONE), ('main', 1, 'features', 2),
            ('main', 1, 'index', 0), ('main', 2, 'role', 8), ('main', 0, 'uuid', v.DATA),
            ('isc', 0, 'role', 1), ('main', 3, 'uuid', v.NONE), ('main', 1, 'name', 'Extra')):
            doc = self.profile()
            doc[kind]['volumes'][index][field] = wrong
            with self.subTest(kind=kind, field=field, index=index), self.assertRaises(ValueError):
                v.validate(doc)
        for key in ('offset', 'size'):
            doc = self.profile()
            doc['main'][key] -= 4096
            with self.assertRaises(ValueError):
                v.validate(doc)
        doc = self.profile()
        doc['main']['volumes'].append(copy.deepcopy(doc['main']['volumes'][1]))
        with self.assertRaises(ValueError):
            v.validate(doc)

    def test_refuse_input_output_and_tools(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            file = root / 'existing'
            file.write_bytes(b'untouched')
            link = root / 'link'
            link.symlink_to(file)
            with patch.object(v, 'reference', side_effect=AssertionError):
                for dest in (file, link, root / 'new'):
                    with self.assertRaises(ValueError):
                        v.build(file, dest, root, file)
            self.assertEqual(file.read_bytes(), b'untouched')
            self.assertFalse((root / 'new').exists())
            with self.assertRaises((OSError, ValueError)):
                v.sources(root)
            with self.assertRaises(ValueError):
                v.regular(link, 9)
            with self.assertRaises(ValueError):
                v.check_tool(file, 'mkapfs')

    def test_only_verified_tools(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in v.PINS:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('raise AssertionError()')
            with self.assertRaises(ValueError), v.reference(root):
                self.fail()

    @unittest.skipUnless(os.environ.get('ICE_VOLUME_REFERENCE'), 'optional local fixed reference')
    def test_real_layout(self):
        ref = Path(os.environ['ICE_VOLUME_REFERENCE'])
        with v.reference(ref) as sd:
            self.assertEqual(sd.geometry(v.DISK), tuple(v.WINDOWS.values()))
            self.assertEqual(sd.store_header(v.store.PAGES, 20), v.store.store_header(v.store.PAGES, 20))
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'fresh'
                with path.open('xb') as out:
                    out.truncate(v.DISK)
                    for offset, data in sd.gpt(v.DISK):
                        out.seek(offset)
                        out.write(data)
                v.verify_gpt(sd, path)
                with path.open('r+b') as out:
                    out.seek(-512, 2)
                    out.write(b'X')
                with self.assertRaises(ValueError):
                    v.verify_gpt(sd, path)
        if os.environ.get('ICE_VOLUME_DISK'):
            self.assertTrue(v.inspect(Path(os.environ['ICE_VOLUME_DISK']), ref)['data_shares_system_space'])


if __name__ == '__main__':
    unittest.main()
