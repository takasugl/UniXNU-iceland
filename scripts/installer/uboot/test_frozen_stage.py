# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Interrupt and replay the OPD2513 placement sequence on anonymous sparse files."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

import frozen_stage as stage
import test_frozen_audit as audit
import test_frozen_store as fixtures
from test_iceland_stock_gpt import stock

gpt = stage.gpt


class Placement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        audit.FrozenAudit.setUpClass()
        cls.addClassCleanup(audit.FrozenAudit.doClassCleanups)
        a = audit.FrozenAudit
        cls.source, cls.raw = a.installed, a.raw
        cls.scratch = a.installed.parent
        key = fixtures._TestKey(cls.scratch)
        scope = stage.boot.signed.Scope(hashlib.sha256(key.anchor).hexdigest(), a.generation, a.identity, fixtures.cp.XID)
        cls.proof = stage.boot.Proof(scope, key.anchor, key.sign(a.raw, a.generation, a.identity),
                                     a.index, key.sign(a.index, a.generation, a.identity), fixtures.cp.XID)
        cls.tables = gpt.prepare(*stock(), **stage.tx.GEOMETRY)

    def test_real_geometry_with_synthetic_pages(self):
        stamp = self.source.stat().st_mtime_ns
        result = stage.rehearse(str(self.source), self.raw, self.proof, self.tables, self.scratch)
        self.assertEqual(result['layout'], 'converted')
        self.assertEqual(result['installed_xid'], fixtures.cp.XID)
        self.assertFalse(result['boot_authorized'])
        self.assertEqual(stamp, self.source.stat().st_mtime_ns)

    def test_every_interruption_leaves_prior_header_unpublished_until_commit(self):
        for phase in stage.STEPS:
            with self.subTest(phase=phase):
                result = stage.rehearse(self.source, self.raw, self.proof, self.tables,
                                         self.scratch, interrupt=phase)
                self.assertEqual(result['resumed_after'], phase)
                self.assertEqual(result['header_seen_on_interrupt'], phase == 'committed')

    def test_mutation_after_assembly_or_in_sparse_gap_prevents_commit(self):
        for position in (0, 4096, 4096*4096):
            with self.subTest(position=position), self.assertRaises(ValueError):
                stage.rehearse(self.source, self.raw, self.proof, self.tables, self.scratch, corrupt=position)

    def test_interrupt_does_not_undo_a_fault_in_an_absent_chunk(self):
        with self.assertRaisesRegex(ValueError, 'signed physical inventory'):
            stage.rehearse(self.source, self.raw, self.proof, self.tables, self.scratch,
                            interrupt='bitmap', corrupt=4096*4096)

    def test_hidden_source_bytes_rejected_before_partitioning(self):
        with tempfile.TemporaryDirectory(dir=self.scratch) as tmp:
            path = Path(tmp) / 'changed'
            store = stage.store
            with self.source.open('rb') as src, path.open('xb') as out:
                out.truncate(store.STORE_BYTES)
                for start, end in store._extents(src.fileno(), 0, stage.fs.END):
                    out.seek(start)
                    out.write(store._read(src.fileno(), start, end-start))
                out.seek(4096*4096)
                out.write(b'x')
            events = []
            with self.assertRaisesRegex(ValueError, 'source inventory'):
                stage.rehearse(path, self.raw, self.proof, self.tables, self.scratch, progress=events.append)
            self.assertEqual(events, [])

    def test_reject_prior_signature_and_wrong_gpt_before_allocation(self):
        changed = self.proof._replace(xid=self.proof.xid+1)
        for proof, tables in [(changed,self.tables), (self.proof,{})]:
            with self.assertRaises(ValueError):
                stage.rehearse(self.source, self.raw, proof, tables, self.scratch)

    def test_no_alias_or_named_target(self):
        with self.source.open('rb') as f, self.assertRaises(ValueError):
            stage._target(f.fileno())
        with tempfile.NamedTemporaryFile() as f, self.assertRaises(ValueError):
            os.ftruncate(f.fileno(), gpt.DISK_BYTES)
            stage._target(f.fileno())


if __name__ == '__main__':
    unittest.main()
