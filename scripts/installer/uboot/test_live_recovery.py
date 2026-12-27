# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic audit callbacks and private ordinary files. No device access."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import live_journal as log
import live_recovery as live
from test_live_journal import SOURCE, INITIAL, A, B

DATA = ('Data', A)
VM = ('VM', B)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def commit(self, head, batch, audit, progress=None):
        return live.commit_verified(self.directory, SOURCE, head, *batch, audit=audit, progress=progress)

    def recover(self, head, audit):
        return live.recover_verified(self.directory, SOURCE, head, audit=audit)

    def test_audit_once_before_write_and_once_per_reopen(self):
        events = []
        def audit(source, history):
            self.assertIs(source, SOURCE)
            self.assertIs(type(history), tuple)
            self.assertEqual(history, (DATA, VM)[:len(history)])
            events.append(('audit', len(history)))
            return (27, 30, 33)[len(history)]
        self.assertEqual(self.recover(INITIAL, audit), ())
        old = self.commit(INITIAL, DATA, audit, events.append)
        candidate = self.commit(old, VM, audit, events.append)
        self.assertEqual((candidate.xid, candidate.sequence), (33, 2))
        self.assertEqual(self.recover(log.decode(log.encode(candidate)), audit), (DATA, VM))
        self.assertEqual(self.recover(old, audit), (DATA,))
        self.assertEqual(events, [('audit', 0), ('audit', 1), *log.STEPS,
                                  ('audit', 2), *log.STEPS, ('audit', 2), ('audit', 1)])

    def test_wrong_final_checkpoint_and_callback_failure_never_append(self):
        old = self.commit(INITIAL, DATA, lambda *_: 30)
        entries = set(self.directory.iterdir())
        for invalid in (None, False, True, 0, 30, 34, 33.0, '33'):
            audit = Mock(return_value=invalid)
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.commit(old, VM, audit)
            audit.assert_called_once_with(SOURCE, (DATA, VM))
        with self.assertRaises(ValueError):
            self.commit(old, VM, None)
        failure = Mock(side_effect=RuntimeError('native replay failed'))
        with self.assertRaisesRegex(RuntimeError, 'native replay'):
            self.commit(old, VM, failure)
        self.assertEqual(failure.call_args_list, [call(SOURCE, (DATA, VM))])
        self.assertEqual(set(self.directory.iterdir()), entries)

    def test_no_replay_on_malformed_or_over_budget_input(self):
        audit = Mock(side_effect=AssertionError('unexpected native replay'))
        for batch in [('System', A), ('Data', bytearray(A)), ('Data', A[:-1]), ('Data', A+A)]:
            with self.assertRaises(ValueError):
                self.commit(INITIAL, batch, audit)
        old = self.commit(INITIAL, DATA, lambda *_: 30)
        with patch.object(log, 'MAX_TOTAL', 7), self.assertRaises(ValueError):
            self.commit(old, VM, audit)
        with patch.object(log, 'MAX_BATCHES', 1), self.assertRaises(ValueError):
            self.commit(old, VM, audit)
        with self.assertRaises(ValueError):
            self.commit(old, DATA, audit)
        with self.assertRaises(ValueError):
            live.recover_verified(self.directory, SOURCE._replace(generation=9), old, audit=audit)
        entry, = self.directory.iterdir()
        entry.write_bytes(b'torn')
        with self.assertRaises(ValueError):
            self.recover(old, audit)
        with self.assertRaises(ValueError):
            self.commit(old, VM, audit)
        audit.assert_not_called()

    def test_reopen_requires_audit_even_with_valid_chain(self):
        # A caller of the low-level journal could have stored the wrong role.
        head = log.commit(self.directory, SOURCE, INITIAL, 'VM', A)
        reject = Mock(side_effect=ValueError('wrong APFS role'))
        with self.assertRaisesRegex(ValueError, 'wrong APFS role'):
            self.recover(head, reject)
        reject.assert_called_once_with(SOURCE, (('VM', A),))
        for audit in (None, lambda *_: 30.0, lambda *_: 27):
            with self.assertRaises(ValueError):
                self.recover(head, audit)

    def test_mutation_during_replay_invalidates_recovery_and_append(self):
        old = self.commit(INITIAL, DATA, lambda *_: 30)
        entry, = self.directory.iterdir()
        saved = entry.read_bytes()
        def change(source, history):
            entry.write_bytes(b'torn')
            return 30 if len(history) == 1 else 33
        with self.assertRaises(ValueError):
            self.recover(old, change)
        entry.write_bytes(saved)
        with self.assertRaises(ValueError):
            self.commit(old, VM, change)
        self.assertEqual(list(self.directory.iterdir()), [entry])

    def test_readback_failure_after_successful_audit_never_adopts(self):
        def corrupt(step):
            if step == 'directory-sync':
                entry, = self.directory.iterdir()
                entry.write_bytes(b'damaged')
        audit = Mock(return_value=30)
        with self.assertRaises(ValueError):
            self.commit(INITIAL, DATA, audit, corrupt)
        audit.assert_called_once_with(SOURCE, (DATA,))
        self.assertEqual(self.recover(INITIAL, lambda *_: 27), ())


if __name__ == '__main__':
    unittest.main()
