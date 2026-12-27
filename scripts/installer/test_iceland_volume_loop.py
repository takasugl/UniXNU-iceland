# SPDX-License-Identifier: BSD-2-Clause-Patent
"""No devices, commands, mounts or privileged operations in this suite."""
from contextlib import contextmanager
from pathlib import Path
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

import iceland_volume_loop as loop

SESSION = '874dc65a-b311-4914-8f2f-1f4012345678'
BACKUP = 'a5' * 32
FD, HELD, CHILD = 45, 47, 51
PATH = Path('/run/ice-unified-test')
DEV = loop.os.makedev(7, 6)
TARGET = loop.os.makedev(8, 16)
VOL = uuid.UUID(SESSION)


class Harness(unittest.TestCase):
    def fake(self, obj, name, **kwargs):
        return self.enterContext(patch.object(obj, name, **kwargs))


class Geometry(Harness):
    def test_rehearsal_or_legacy_flags_never_authorize_unified(self):
        self.fake(loop.os, 'geteuid', return_value=0)
        gate = self.fake(loop.fresh.center, 'operator_enabled', return_value=True)
        flag = self.fake(loop.fresh, 'FLAG')
        flag.is_symlink.return_value = False
        flag.is_file.return_value = True
        for text in ('OPD2513-stock-v1', 'OPD2513-volume-offline-v1', 'OPD2513-unified-v1 '):
            flag.read_bytes.return_value = text.encode()
            self.assertFalse(loop._armed())
        flag.read_bytes.return_value = b'OPD2513-unified-v1'
        self.assertTrue(loop._armed())
        gate.return_value = False
        self.assertFalse(loop._armed())

    def test_fixed_bounds_and_exact_loop_binding(self):
        self.assertEqual((loop.OFFSET, loop.LENGTH), (64 << 30, 64 << 30))
        self.assertLess(loop.OFFSET + loop.LENGTH, 299 << 30)
        source = SimpleNamespace(st_dev=9, st_ino=86, st_rdev=TARGET, st_mode=stat.S_IFBLK)
        self.fake(loop.os, 'fstat', return_value=source)
        status = (9, 86, TARGET, 64 << 30, 64 << 30, 6, 0, 0, 4)
        def fake(_, op, arg):
            if op == loop.CONFIGURE:
                self.assertEqual(struct.unpack_from('<II', arg), (HELD, 4096))
                self.assertEqual(loop.INFO.unpack_from(arg, 8), (0, 0, 0, *status[3:5], 0, 0, 0, 4))
                return 0
            self.assertEqual(op, loop.STATUS)
            return loop.INFO.pack(*status)
        ioctl = self.fake(loop.fcntl, 'ioctl', side_effect=fake)
        self.fake(loop, '_geometry')
        loop._configure(CHILD, HELD, DEV)
        self.assertEqual(ioctl.call_count, 2)
        for i in range(9):
            bad = list(status)
            bad[i] ^= 1
            ioctl.side_effect = [loop.INFO.pack(*bad)]
            with self.assertRaises(ValueError):
                loop._check_loop(CHILD, HELD, DEV)

    def test_sector_size_and_byte_length(self):
        for size, sector, ok in [(300, 4096, True), (301, 4096, False), (300, 512, False), (299, 4096, False)]:
            with patch.object(loop.fcntl, 'ioctl', side_effect=[struct.pack('<Q', size << 30), struct.pack('<I', sector)]):
                if ok:
                    loop._geometry(FD, 300 << 30)
                else:
                    with self.assertRaises(ValueError):
                        loop._geometry(FD, 300 << 30)

    def test_same_device_new_description_refused(self):
        self.fake(loop.fcntl, 'fcntl', return_value=0)
        with self.assertRaises(ValueError):
            loop._same(FD, HELD)

    def test_mount_flags_aliases_and_wrong_type(self):
        source = '17 3 7:6 / /run/ice-unified-test rw,nosuid,nodev,noexec,noatime - ext4 /dev/loop6 rw'
        for text, ok in [(source, True), ('', False), (source.replace('noexec,', ''), False),
                         (source.replace('ext4', 'apfs'), False), (source.replace('7:6', '7:8'), False),
                         (source+'\n'+source.replace(str(PATH), '/else'), False),
                         (source+'\n'+source.replace('7:6', '7:8'), False)]:
            with patch.object(loop, '_mountinfo', return_value=[x.split() for x in text.splitlines()]):
                self.assertEqual(loop._mounted(PATH, DEV), ok)

    def test_internal_journal_only(self):
        sb = bytearray(1024)
        struct.pack_into('<I', sb, 4, loop.LENGTH//4096)
        struct.pack_into('<I', sb, 24, 2)
        sb[56:58] = b'\x53\xef'
        struct.pack_into('<I', sb, 92, 4)
        sb[104:120] = VOL.bytes
        struct.pack_into('<II', sb, 224, 8, 0)
        read = self.fake(loop.os, 'pread', return_value=bytes(sb))
        loop._superblock(CHILD, VOL)
        for offset in (4, 24, 56, 92, 104, 208, 224, 228, 336):
            bad = bytearray(sb)
            bad[offset] ^= 4
            read.return_value = bytes(bad)
            with self.assertRaises(ValueError):
                loop._superblock(CHILD, VOL)

    def test_wrong_target_or_unknown_loop_cannot_prove_detach(self):
        self.fake(loop, '_fd', return_value=(TARGET, 8))
        check = self.fake(loop, '_aliases', return_value=[])
        self.assertTrue(loop.cache_detached(FD))
        check.return_value = [DEV]
        self.assertFalse(loop.cache_detached(FD))
        check.side_effect = OSError()
        self.assertFalse(loop.cache_detached(FD))
        self.assertFalse(loop.cache_mounted(FD, PATH))

    def test_fresh_cache_only(self):
        read = self.fake(loop.os, 'pread', side_effect=lambda fd, n, off: bytes(n))
        loop._blank(HELD)
        for data in (b'', b'\0'*4095, b'SHNGDATA'+bytes(4088), b'SHNGROOT'+bytes(4088)):
            read.side_effect = [data]
            with self.assertRaises(ValueError):
                loop._blank(HELD)
        read.side_effect = [bytes(4096), b'\x01'*4096]
        with self.assertRaises(ValueError):
            loop._blank(HELD)


    def test_middle_of_scratch_and_truncated_reads(self):
        guard = Mock()
        with patch.object(loop, 'LENGTH', 5 << 20):
            end = loop.OFFSET + loop.LENGTH
            for bad in ('short', 'occupied', None):
                expected = loop.OFFSET
                def read(fd, n, pos):
                    nonlocal expected
                    self.assertEqual((fd,pos),(HELD,expected))
                    expected += n
                    self.assertLessEqual(expected, end)
                    if bad and pos <= loop.OFFSET+(2<<20) < expected:
                        return bytes(n-1) + (b'' if bad == 'short' else b'!')
                    return bytes(n)
                with patch.object(loop.os,'pread',side_effect=read):
                    if bad:
                        with self.assertRaises(ValueError):
                            loop._verify_empty(HELD,guard)
                    else:
                        loop._verify_empty(HELD,guard)
                        self.assertEqual(expected,end)
                        guard.assert_called()

    def test_mkfs_confined_to_inherited_loop_descriptor(self):
        run = self.fake(loop.sp, 'run')
        self.fake(loop.os, 'fsync')
        self.fake(loop, '_superblock')
        loop._format(CHILD, VOL)
        args = run.call_args.args[0]
        self.assertEqual(args[-2:], [f'/proc/self/fd/{CHILD}', str(64 << 18)])
        self.assertEqual(run.call_args.kwargs['pass_fds'], (CHILD,))
        self.assertIn('nodiscard', args)
        self.assertFalse(any('/dev/' in item for item in args))

    def test_incomplete_mount_is_cleaned_up_only_when_owned(self):
        before = SimpleNamespace(st_dev=123, st_ino=1)
        self.fake(loop.tempfile, 'mkdtemp', return_value=str(PATH))
        self.fake(Path, 'is_symlink', return_value=False)
        self.fake(loop, '_mountinfo', return_value=[])
        remove = self.fake(Path, 'rmdir')
        run = self.fake(loop, '_run')
        for other in (False, True):
            with self.subTest(replaced=other):
                run.reset_mock()
                remove.reset_mock()
                run.side_effect = [TimeoutError(), None]
                mounted = SimpleNamespace(st_dev=999 if other else DEV, st_ino=2)
                with patch.object(Path, 'lstat', side_effect=[before, mounted, before]), \
                        patch.object(Path, 'is_mount', side_effect=[True, False]), \
                        self.assertRaises(ValueError if other else TimeoutError), loop._mount(CHILD, DEV):
                    self.fail('entered')
                self.assertEqual(run.call_count, 1 if other else 2)
                self.assertEqual(remove.call_count, 0 if other else 1)
                if not other:
                    self.assertEqual(run.call_args.args[0], [loop.local.UMOUNT, PATH])

    def test_whole_disk_userdata_and_inherited_fds_rejected(self):
        self.fake(loop.os, 'fstat', return_value=SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=TARGET))
        self.fake(loop.fcntl, 'fcntl', return_value=loop.os.O_RDWR)
        inheritable = self.fake(loop.os, 'get_inheritable', return_value=True)
        with self.assertRaises(ValueError):
            loop._fd(FD)
        inheritable.return_value = False
        for node in ('sda', 'sda15', 'loop0', 'dm-0', 'sda17'):
            with patch.object(Path, 'resolve', return_value=Path('/sys/ufs/sda') / node), self.assertRaises(ValueError):
                loop._fd(FD)

    def test_loop_detachment_must_be_proven(self):
        self.fake(loop.local, '_unused', return_value=(Path('/dev/loop6'), DEV))
        self.fake(loop.os, 'open', return_value=CHILD)
        self.fake(loop.os, 'fstat', return_value=SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=DEV))
        self.fake(loop, '_configure')
        close = self.fake(loop.os, 'close')
        self.fake(loop, '_number', return_value=DEV)
        self.fake(Path, 'exists', return_value=True)
        with self.assertRaises(ValueError), loop._loop(HELD) as pair:
            self.assertEqual(pair, (CHILD, DEV))
        close.assert_called_once_with(CHILD)


class Lifecycle(Harness):
    def setUp(self):
        self.events = []
        self.permit = Mock(return_value=True)
        self.fake(loop, '_target', return_value=('board', TARGET))
        self.fake(loop, '_same')
        self.fake(loop, '_fd', return_value=(TARGET, 8))
        self.fake(loop, '_aliases', side_effect=lambda _: [DEV] if self.events and self.events[-1]!='detach' else [])
        self.fake(loop.os, 'fsync')
        self.fake(loop.os, 'dup', return_value=HELD)
        self.close = self.fake(loop.os, 'close')
        self.blank = self.fake(loop, '_blank')
        self.scan = self.fake(loop, '_verify_empty')
        self.fake(loop, '_preflight')
        self.fake(loop, '_check_loop')
        self.fake(loop, '_superblock')
        self.fake(loop, '_loop', side_effect=self.child)
        self.make = self.fake(loop, '_format', side_effect=lambda *_: self.events.append('mkfs'))
        self.fake(loop, '_mount', side_effect=self.mount)
        self.fake(loop, '_is_private', return_value=True)
        self.check = self.fake(loop, '_mounted', return_value=True)

    @contextmanager
    def child(self, held):
        self.assertEqual(held, HELD)
        self.events.append('bind')
        try:
            yield CHILD, DEV
        finally:
            self.events.append('detach')

    @contextmanager
    def mount(self, child, dev):
        self.assertEqual((child, dev), (CHILD, DEV))
        self.events.append('mount')
        try:
            yield PATH
        finally:
            self.events.append('unmount')

    def open(self, **updates):
        kw = dict(session=SESSION, backup=BACKUP, authorize=self.permit)
        return loop.workspace(FD, **(kw | updates))

    def test_lease_bound_to_exact_fd_path_and_callback(self):
        with self.open() as root:
            self.assertEqual(root, PATH)
            self.assertTrue(loop.cache_mounted(FD, root))
            self.assertFalse(loop.cache_mounted(HELD, root))
            self.assertFalse(loop.cache_mounted(FD, root.parent))
            self.assertFalse(loop.cache_detached(FD))
            self.check.return_value = False
            self.assertFalse(loop.cache_mounted(FD, root))
            self.check.return_value = True
            with self.assertRaises(ValueError), self.open():
                self.fail('nested workspace')
        self.assertEqual(self.events, ['bind', 'mkfs', 'mount', 'unmount', 'detach'])
        self.assertFalse(loop.cache_mounted(FD, PATH))
        self.assertTrue(loop.cache_detached(FD))
        self.assertGreaterEqual(self.permit.call_count, 3)
        for call in self.permit.call_args_list:
            self.assertEqual(call.args, (FD, SESSION, BACKUP))
        self.close.assert_called_once_with(HELD)

    def test_bad_evidence_cannot_prepare(self):
        for updates in (dict(backup=''), dict(backup='0'*64), dict(backup=True), dict(session='invalid'),
                        dict(session=str(uuid.UUID(int=0))), dict(authorize=True), dict(authorize=None),
                        dict(authorize=lambda *_: 1), dict(authorize=lambda *_: False)):
            with self.subTest(fields=updates), self.assertRaises(ValueError), self.open(**updates):
                self.fail('entered')
        self.blank.side_effect = ValueError('not blank')
        with self.assertRaises(ValueError), self.open():
            self.fail('entered')
        self.assertFalse(self.events)

    def test_cached_context_cannot_be_inherited_after_fork(self):
        with self.open() as root:
            with patch.object(loop.os, 'getpid', return_value=-1):
                self.assertFalse(loop.cache_mounted(FD, root))

    def test_revocation_before_format(self):
        self.permit.side_effect = [True, False]
        with self.assertRaises(ValueError), self.open():
            self.fail('entered')
        self.make.assert_not_called()

    def test_scratch_check_failure_prevents_format(self):
        self.scan.side_effect = ValueError('unknown bytes')
        with self.assertRaises(ValueError), self.open():
            self.fail('entered')
        self.make.assert_not_called()

    def test_interrupted_or_invalid_mount_always_tears_down(self):
        for failure in ('work', 'wrong mount'):
            self.events.clear()
            self.check.return_value = failure == 'work'
            with self.assertRaises(InterruptedError if failure == 'work' else ValueError), self.open():
                raise InterruptedError()
            self.assertEqual(self.events[-2:], ['unmount', 'detach'])
            self.assertFalse(loop.cache_mounted(FD, PATH))
            self.assertTrue(loop.cache_detached(FD))

    def test_failed_format_stops_before_mount(self):
        self.make.side_effect = OSError('failed mkfs')
        with self.assertRaises(OSError), self.open():
            self.fail('entered')
        self.assertEqual(self.events, ['bind', 'detach'])


if __name__ == '__main__':
    unittest.main()
