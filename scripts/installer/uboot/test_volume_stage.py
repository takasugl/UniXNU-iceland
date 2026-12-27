# SPDX-License-Identifier: BSD-2-Clause-Patent
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_frozen_reader as reader


class StageTests(unittest.TestCase):
    def test_transfer_and_restart(self):
        rows = (0, 1, 3, reader.PRIMARY, reader.LAST)
        index = reader.fixture(rows)
        blocks = b''.join(bytes([1+p % 251])*4096 for i in rows
                          for p in range(i*32, min(i*32+32, reader.fs.BLOCKS)))
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work)/'stage'
            libs = [] if sys.platform == 'darwin' else ['-lcrypto']
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++20', '-O2', '-Wall', '-Wextra',
                            '-Werror', HERE/'test_volume_stage.cpp', *libs, '-o', exe], check=True)
            result = subprocess.run([exe], cwd=work, check=True, stdout=subprocess.PIPE,
                                    input=reader.PIN+reader.ID+hashlib.sha384(index).digest()+index+blocks)
            self.assertEqual(result.stdout, b'stage checked\n')


class HostTests(unittest.TestCase):
    def test_interrupt_and_resume(self):
        import volume_stage as stage
        from test_frozen_stage import Placement
        Placement.setUpClass()
        self.addClassCleanup(Placement.doClassCleanups)
        t = Placement
        state = []
        def send(first, count, data):
            self.assertGreater(len(data), (count-1)*reader.fs.CHUNK)
            if state:
                raise InterruptedError
            state.append((first, count, data))
            return len(data)
        with self.assertRaises(InterruptedError):
            stage.stream(t.source, t.raw, t.proof, send, limit=1)
        def accept(at, n, data):
            self.assertEqual(at, len(state))
            state.append((at, n, data))
            return len(data)
        result = stage.stream(t.source, t.raw, t.proof, accept, limit=1, start=1)
        self.assertEqual(result, len(state))
        rows = reader.fs.ENTRY.iter_unpack(t.proof.index[reader.fs.HEADER.size:])
        self.assertEqual([hashlib.sha384(d).digest() for _, _, d in state], [v for _, v in rows])
        for start, limit in ((0, 0), (-1, 1), (True, 1), (result, 1), (0, 1025)):
            with self.assertRaises(ValueError):
                stage.stream(t.source, t.raw, t.proof, self.fail, start=start, limit=limit)
        for bad in (None, True, 0, -1):
            with self.assertRaises(ValueError):
                stage.stream(t.source, t.raw, t.proof, lambda *a: bad)
        with self.assertRaises(ValueError):
            stage.stream(t.source, t.raw, t.proof._replace(index_manifest=b''), self.fail)
        with self.assertRaises(ValueError):
            stage.stream(t.source, t.raw+b'X', t.proof, self.fail)


if __name__ == "__main__":
    unittest.main()
