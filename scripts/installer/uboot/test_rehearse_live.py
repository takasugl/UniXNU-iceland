# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline rehearsal command tests with isolated inputs and caller-held pins."""
from contextlib import contextmanager
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import rehearse_live as app
from test_live_journal import SOURCE, INITIAL, A, B


class Rehearsal(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pages = self.folder/'journal'
        self.pages.mkdir(mode=0o700)
        self.trace = self.folder/'trace'
        self.trace.write_bytes(A)
        self.args = dict(installed=None, disk=None, raw=None, proof=None, directory=self.pages)

        @contextmanager
        def checked(*_):
            def audit(source, batches):
                self.assertIs(source, SOURCE)
                self.assertEqual(batches, (('Data', A), ('VM', B))[:len(batches)])
                return (27,30,33)[len(batches)]
            yield SOURCE, audit
        self.enterContext(patch.object(app.native,'checked',checked))

    def append(self, head, role='Data', records=A):
        return app.run(**self.args, head=head, role=role, trace=self.trace,
                       trace_sha256=hashlib.sha256(records).hexdigest())

    def test_initial_only_for_new_and_exact_external_selection(self):
        raw = self.append(None)
        self.assertEqual(app.journal.decode(raw).xid, 30)
        self.trace.write_bytes(B)
        next_head = self.append(app.read_head(io.BytesIO(raw)), 'VM', B)
        self.assertEqual(app.journal.decode(next_head).xid, 33)
        for expected in raw,next_head:
            self.assertEqual(app.run(**self.args,head=app.journal.decode(expected)),expected)
        with self.assertRaises(ValueError):
            self.append(None,'VM',B)

    def test_reject_missing_or_broken_expectations(self):
        for bad in (b'', app.journal.encode(INITIAL)[:-1], app.journal.encode(INITIAL)+b'0'):
            with self.assertRaises(ValueError):
                app.read_head(io.BytesIO(bad))
        with self.assertRaises(ValueError):
            app.run(**self.args,head=None)
        with self.assertRaises(ValueError):
            self.append(None,'Data',B)
        with self.assertRaises(ValueError):
            app.run(**self.args,head=INITIAL,role='Data')
        with self.assertRaises(ValueError):
            self.append(None,'Preboot')
        self.assertFalse(list(self.pages.iterdir()))


if __name__ == '__main__':
    unittest.main()
