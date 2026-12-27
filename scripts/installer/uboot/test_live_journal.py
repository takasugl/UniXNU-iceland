# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Only synthetic transactions, private files and independent in-memory heads."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

import live_journal as log
import test_checkpoint as cp

SOURCE = log.Source('1'*64, '2'*96, '3'*96, 8, uuid.UUID(int=1), 27)
INITIAL = log.initial(SOURCE)
FIRST = cp.update.FIRST


def page(number, value):
    return struct.pack('<Q', number) + value


def batch(xid, tag=b'a'):
    # Echo the same logical page in order, including a zero overwrite.
    return (page(FIRST+211, tag*4096) + page(FIRST+211, bytes(4096)) +
            page(FIRST+211, b'b'*4096) + page(FIRST, cp.fixture(xid)[0]))


A, B = batch(30), batch(33, b'c')


def child(folder, stop):
    """Parent holds the only accepted head. No cleanup or implicit adoption."""
    old = log.decode(sys.stdin.buffer.read())
    def event(step):
        if step == stop:
            os._exit(27)
    new = log.commit(folder, SOURCE, old, 'VM', B, progress=event)
    if stop == 'before-accept':
        os._exit(27)
    sys.stdout.buffer.write(log.encode(new))
    sys.stdout.buffer.flush()
    os._exit(28)


class Journal(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.dir = self.root/'pages'
        self.dir.mkdir(mode=0o700)

    def advance(self):
        return log.commit(self.dir, SOURCE, INITIAL, 'Data', A)

    def run_child(self, old, stop):
        result = subprocess.run([sys.executable, '-B', Path(__file__).resolve(), 'child', self.dir, stop],
                                input=log.encode(old), stdout=subprocess.PIPE, timeout=15)
        self.assertEqual(result.returncode, 28 if stop == 'after-accept' else 27)
        if result.returncode == 27:
            self.assertEqual(result.stdout, b'')
        else:
            return log.decode(result.stdout)

    def test_cold_reopen_and_interrupted_candidate(self):
        self.assertEqual(log.recover(self.dir, SOURCE, INITIAL), ())
        old = self.advance()
        self.assertEqual((old.sequence, old.xid), (1, 30))
        for stop in (*log.STEPS, 'before-accept'):
            with self.subTest(stop=stop):
                self.run_child(old, stop)
                self.assertEqual(log.recover(self.dir, SOURCE, old), (('Data', A),))
        new = self.run_child(old, 'after-accept')
        self.assertEqual((new.sequence, new.xid), (2, 33))
        self.assertEqual(log.recover(self.dir, SOURCE, new), (('Data', A), ('VM', B)))
        self.assertEqual(log.recover(self.dir, SOURCE, old), (('Data', A),))

    def test_wrong_disk_generation_identity_and_external_pin(self):
        old = self.advance()
        for key, value in [('disk_identity', '4'*64), ('container', uuid.UUID(int=2)), ('generation', 7),
                           ('map_sha384', '5'*96), ('index_sha384', '6'*96), ('xid', 26)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                log.recover(self.dir, SOURCE._replace(**{key: value}), old)
        for head in (old._replace(sequence=2), old._replace(xid=29), old._replace(sha384='7'*96),
                     INITIAL._replace(xid=28), old._replace(sequence=True), old._replace(sequence=2**64),
                     old._replace(sha384='0'*96), old._replace(sha384='../'+'a'*93)):
            with self.assertRaises(ValueError):
                log.recover(self.dir, SOURCE, head)
        blob = log.encode(old)
        for damaged in (blob[:-1], blob+b'x', blob[:13]+bytes([blob[13]^1])+blob[14:]):
            with self.assertRaises(ValueError):
                log.decode(damaged)
        for field, value in [('generation', False), ('generation', 1<<64), ('disk_identity', '0'*64),
                             ('container', uuid.UUID(int=0)), ('xid', (1<<64)-1), ('map_sha384', '1'*95)]:
            with self.assertRaises(ValueError):
                log.initial(SOURCE._replace(**{field: value}))

    def test_missing_head_old_branch_and_parent_tampering(self):
        old = self.advance()
        parent, = self.dir.iterdir()
        new = log.commit(self.dir, SOURCE, old, 'VM', B)
        tail, = set(self.dir.iterdir())-{parent}
        raw = tail.read_bytes()
        tail.unlink()
        with self.assertRaises(ValueError):
            log.recover(self.dir, SOURCE, new)
        branch = log.commit(self.dir, SOURCE, old, 'Data', B)
        self.assertEqual(branch.sequence, new.sequence)
        self.assertNotEqual(branch.sha384, new.sha384)
        with self.assertRaises(ValueError):
            log.recover(self.dir, SOURCE, new)
        tail.write_bytes(raw)
        tail.chmod(0o600)
        for path in (tail, parent):
            saved = path.read_bytes()
            for bad in (saved[:-1], saved + b'\0', saved[:12] + bytes([saved[12]^1]) + saved[13:],
                        saved[:-4097] + bytes([saved[-4097]^1]) + saved[-4096:]):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    log.recover(self.dir, SOURCE, new)
                with self.assertRaises(ValueError):
                    log.commit(self.dir, SOURCE, new, 'VM', batch(36))
            path.write_bytes(saved)
        self.assertEqual(log.recover(self.dir, SOURCE, new), (('Data', A), ('VM', B)))

    def test_never_follow_substituted_or_nonprivate_paths(self):
        old = self.advance()
        entry, = self.dir.iterdir()
        self.assertEqual(entry.stat().st_mode & 0o7777, 0o600)
        entry.chmod(0o644)
        with self.assertRaises(ValueError):
            log.recover(self.dir, SOURCE, old)
        entry.chmod(0o600)
        other = self.root/'other'
        os.link(entry, other)
        with self.assertRaises(ValueError):
            log.recover(self.dir, SOURCE, old)
        entry.unlink()
        entry.symlink_to(other)
        with self.assertRaises(ValueError):
            log.recover(self.dir, SOURCE, old)
        entry.unlink()
        entry.mkdir()
        with self.assertRaises(ValueError):
            log.recover(self.dir, SOURCE, old)
        alias = self.root/'alias'
        alias.symlink_to(self.dir)
        with self.assertRaises(ValueError):
            log.commit(alias, SOURCE, INITIAL, 'Data', A)
        self.dir.chmod(0o755)
        with self.assertRaises(ValueError):
            self.advance()
        self.dir.chmod(0o700)
        (self.root/'.git').touch()
        with self.assertRaises(ValueError):
            self.advance()

    def test_invalid_framing_bounds_final_nx_and_order(self):
        self.assertEqual((log.FIRST, log.END), (FIRST, FIRST+cp.update.COUNT))
        for records in (b'', A[1:], A+b'\0', A[:-4104], A+A, batch(27), batch(26),
                        page(FIRST-1, bytes(4096))+A, page(log.END, bytes(4096))+A,
                        page((1<<64)-1, bytes(4096))+A, bytearray(A),
                        A[:-1]+bytes([A[-1]^1])):
            with self.assertRaises(ValueError):
                log.commit(self.dir, SOURCE, INITIAL, 'Data', records)
        for role in ('System', 'Preboot', 1, b'Data'):
            with self.assertRaises(ValueError):
                log.commit(self.dir, SOURCE, INITIAL, role, A)
        foreign = SOURCE._replace(container=uuid.UUID(int=2))
        with self.assertRaises(ValueError):
            log.commit(self.dir, foreign, log.initial(foreign), 'VM', B)
        self.assertFalse(list(self.dir.iterdir()))

    def test_bounded_history_and_64_bit_xid(self):
        self.assertEqual(log.MAX_RECORDS, 16384)
        start = SOURCE._replace(xid=1<<60)
        end = (1<<60) + 4
        with patch.object(log, 'MAX_RECORDS', 4), patch.object(log, 'MAX_TOTAL', 7):
            old = log.commit(self.dir, start, log.initial(start), 'VM', batch(end))
            self.assertEqual(old.xid, end)
            with self.assertRaises(ValueError):
                log.commit(self.dir, start, old, 'VM', batch(end+2))
            with self.assertRaises(ValueError):
                log.commit(self.dir, SOURCE, INITIAL, 'VM', A[:4104]+A)
        with patch.object(log, 'MAX_BATCHES', 1), self.assertRaises(ValueError):
            log.commit(self.dir, start, old, 'VM', batch(end+2))

    def test_exact_batch_limit_with_repeated_pages(self):
        records = A[:log.RECORD]*(log.MAX_RECORDS-4)+A
        head = log.commit(self.dir, SOURCE, INITIAL, 'Data', records)
        self.assertEqual(log.recover(self.dir, SOURCE, head), (('Data', records),))

    def test_detect_replacement_even_with_identical_bytes(self):
        old = self.advance()
        parent, = self.dir.iterdir()
        def replace(step):
            if step == 'directory-sync':
                path, = set(self.dir.iterdir())-{parent}
                saved = self.root/'copy'
                saved.write_bytes(path.read_bytes())
                saved.chmod(0o600)
                saved.replace(path)
        with self.assertRaises(ValueError):
            log.commit(self.dir, SOURCE, old, 'VM', B, progress=replace)
        self.assertEqual(log.recover(self.dir, SOURCE, old), (('Data', A),))

    def test_barriers_failed_readback_and_collisions(self):
        old = self.advance()
        previous, = self.dir.iterdir()
        for fail in ([OSError('file')], [None, OSError('directory')]):
            with patch.object(log.os, 'fsync', side_effect=fail), self.assertRaises(OSError):
                log.commit(self.dir, SOURCE, old, 'VM', B)
        def corrupt(step):
            if step == 'directory-sync':
                fresh, = set(self.dir.iterdir()) - existing
                fresh.write_bytes(b'torn')
        existing = set(self.dir.iterdir())
        with self.assertRaises(ValueError):
            log.commit(self.dir, SOURCE, old, 'VM', B, progress=corrupt)
        with patch.object(log.os, 'urandom', return_value=b'k'*16):
            new = log.commit(self.dir, SOURCE, old, 'VM', B)
            with self.assertRaises(FileExistsError):
                log.commit(self.dir, SOURCE, old, 'VM', B)
        self.assertEqual(log.recover(self.dir, SOURCE, new)[-1], ('VM', B))
        self.assertTrue(previous.exists())


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == 'child':
        child(Path(sys.argv[2]), sys.argv[3])
    else:
        unittest.main()
