# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Conditional ARM64 Linux test. Only disposable empty APFS volumes.

Set ICE_VOLUME_REFERENCE and ICE_VOLUME_MKAPFS to the pinned local inputs.
Use TMPDIR on a sparse filesystem outside Git. No mounts, device access,
installed data, Apple images, real updates or deployment products.
"""
from contextlib import closing, ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

import iceland_store as store
import iceland_volume as volume
import iceland_volume_update as update


def _identity(label):
    return str(uuid.uuid5(uuid.NAMESPACE_OID, 'iceland.synthetic.' + label)).upper()


def _synthetic(sd, tools, mk, isc, folder, label):
    """Assemble a blank System with a paired Data and empty Preboot and VM."""
    system = folder / (label + '-system')
    disk = folder / (label + '-disk')
    with system.open('xb') as f:
        f.truncate(512 << 20)
    subprocess.run([str(mk), '-s', '-L', 'System', '-u', _identity(label), system],
                   check=True, timeout=60, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    image = tools.Image(system)
    with closing(image.handle), closing(image.map):
        (_, _, block, ap), = tools.Container(image).volumes()
        struct.pack_into('<H', ap, tools.APSB_ROLE, tools.ROLES['S'])
        image.put(block, ap)
        image.map.flush()
    with disk.open('xb') as out:
        out.truncate(store.DISK_BYTES)
        for offset, data in sd.gpt(store.DISK_BYTES):
            store._write(out.fileno(), offset, data)
        for box, path in (('isc', isc), ('main', system)):
            start, _ = volume.WINDOWS[box]
            with path.open('rb') as src:
                for at, data in store._chunks(src.fileno(), 0, path.stat().st_size):
                    store._write(out.fileno(), start + at, data)
        os.fsync(out.fileno())
    start, size = volume.WINDOWS['main']
    image = tools.Image(disk, start, size)
    with closing(image.handle), closing(image.map):
        tools.add_volumes(image, [('Data', tools.ROLES['D'], False, volume.DATA),
                                  ('Preboot', tools.ROLES['B'], False, _identity(label + '.preboot')),
                                  ('VM', tools.ROLES['V'], False, volume.IDS['VM'])],
                          grow_to=size, group_with=0)
        image.map.flush()
        os.fsync(image.handle.fileno())
    return disk


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() in ('aarch64', 'arm64')
                     and os.geteuid() != 0 and os.environ.get('ICE_VOLUME_REFERENCE')
                     and os.environ.get('ICE_VOLUME_MKAPFS'), 'requires unprivileged ARM64 Linux with pinned tools')
class SyntheticTransaction(unittest.TestCase):
    def test_empty_system_swap_and_restart(self):
        ref = Path(os.environ['ICE_VOLUME_REFERENCE']).resolve(strict=True)
        mk = volume.check_tool(Path(os.environ['ICE_VOLUME_MKAPFS']), 'mkapfs')
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='ice-transaction-')))
        self.enterContext(patch.object(tempfile, 'tempdir', str(folder)))
        with volume.reference(ref) as sd, redirect_stdout(io.StringIO()), ExitStack() as files:
            isc = folder / 'empty-isc'
            tools = sd.volume_tools(mk)
            tools.subprocess = volume._Formatter(mk)

            # The reference's isc_container and empty_volume leave open files
            # to the interpreter. Close their scratch mappings before scanning.
            class Image(tools.Image):
                def __init__(self, *args):
                    super().__init__(*args)
                    files.callback(self.handle.close)
                    files.callback(self.map.close)

            tools.Image = Image
            sd.isc_container(tools, mk, isc, volume.IDS)
            old = _synthetic(sd, tools, mk, isc, folder, 'previous')
            candidate = _synthetic(sd, tools, mk, isc, folder, 'candidate')
        for disk, label in ((old, 'previous'), (candidate, 'candidate')):
            volumes = update.inspect(ref, disk)['volumes']
            self.assertEqual(volumes, {0: (1, _identity(label)), 1: (64, volume.DATA),
                                       2: (16, _identity(label + '.preboot')), 3: (8, volume.IDS['VM'])})
        installed = folder / 'original-store'
        report = store.build(old, installed)
        source_store = folder / 'source-store'
        source_report = store.build(candidate, source_store)
        identity = source_report['disk_identity']
        self.assertNotEqual(identity, report['disk_identity'])
        inputs = {path: store._stamp(path.stat()) for path in (installed, old, candidate)}
        self.assertEqual(update.rehearse(ref, installed, old, source_identity=report['disk_identity'])['status'],
                         'unchanged')
        stages = ['pages', 'bitmap', 'commit', 'copy']
        for at, stop in enumerate(stages):
            events = []

            def interrupt(stage):
                events.append(stage)
                if stage == stop:
                    raise InterruptedError

            with self.subTest(stage=stop):
                with self.assertRaises(InterruptedError):
                    update.rehearse(ref, installed, candidate, source_identity=identity, progress=interrupt)
                self.assertEqual(events, stages[:at + 1])
                self.assertEqual(inputs, {path: store._stamp(path.stat()) for path in inputs})
                self.assertEqual(report, store.verify(old, installed, expected=report))
        events = []
        result = update.rehearse(ref, installed, candidate, source_identity=identity, progress=events.append)
        self.assertEqual(events, stages)
        self.assertEqual(result['status'], 'rehearsed')
        self.assertEqual(result['stages'], stages)
        self.assertEqual(result['source_identity'], identity)
        self.assertEqual(result['data_uuid'], volume.DATA)
        self.assertEqual(result['vm_uuid'], volume.IDS['VM'])
        self.assertGreater(result['candidate_xid'], result['installed_xid'])
        self.assertFalse(result['device_tested'])
        self.assertEqual(inputs, {path: store._stamp(path.stat()) for path in inputs})
        self.assertEqual(report, store.verify(old, installed, expected=report))
        self.assertEqual(source_report, store.verify(candidate, source_store, expected=source_report))


if __name__ == '__main__':
    unittest.main()
