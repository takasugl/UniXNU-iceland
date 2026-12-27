# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Memory-only stock installation and recovery. No devices, mounts or subprocesses."""

import contextlib
from dataclasses import replace
from pathlib import Path
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import iceland_local as local
import iceland_transaction as tx
import iceland_stock_gpt as gpt
import iceland_fresh as fresh
from iceland_layout import BLOCK
from iceland_probe import digest
import test_iceland_transaction as fixture
from test_iceland_clean import seed

SOURCE = digest(b"proof")
OTHER = digest(b"other")
M = 1 << 20


class Loss(BaseException):
    pass


class InstallTests(unittest.TestCase):
    def setUp(self):
        case = fixture.TransactionTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.io, self.package = case.disk, replace(case.package, identity=SOURCE)
        self.io.identity = {
            **self.io.android, "boot_table": digest(b"board"), "boot_session": "fixture",
            "slot": "b", "unlocked": True, "successful": True, "boot_environment": "uboot-ram",
        }
        self.io.exclusive = contextlib.nullcontext
        self.io.fd = 42
        self.io.zero = self.zero
        self.events = self.io.events
        self.zeroes = []
        self.model = dict(fresh=True, slot="b", session="fixture", resume=False, mirror=True,
                          boot_table=digest(b"board"), disk=digest(b"".join(self.io.pair)))
        self.mock(local, "preflight", return_value=True)
        self.mock(fresh, "armed", return_value=True)
        self.mock(fresh, "inspect", side_effect=lambda: self.model.copy())
        self.mock(fresh, "inventory", side_effect=self.inventory)
        self.mock(local, "Linux", return_value=self.io)
        self.mock(tx.boot, "_stock", side_effect=self.stock_check)
        self.downloads = 0

    def mock(self, target, name, **kw):
        return self.enterContext(patch.object(target, name, **kw))

    @staticmethod
    def stock_check(data, expected, allowed):
        if digest(data) != expected or expected not in allowed:
            raise ValueError("bad stock")

    def inventory(self):
        pair = gpt.read_pair(self.io.read, **tx.GEOMETRY)
        return {**self.io.identity, **self.io.android}, {}, pair, self.model["resume"]

    def restart(self):
        identity, _, pair, _ = self.inventory()
        self.io.identity = dict(identity, local_resume=True)
        self.model.update(resume=True, local_resume=True, disk=digest(b"".join(pair)),
                          mirror=self.io.boot("boot_a") != self.io.boot("boot_b"))
        self.events.clear()

    def zero(self, offset, count, progress):
        self.zeroes.append((offset, count))
        self.events.append("erase")
        for off in list(self.io.data):
            if offset <= off < offset + count:
                del self.io.data[off]

    @contextlib.contextmanager
    def acquire(self, io, saved, progress):
        self.assertIs(io, self.io)
        self.assertEqual(saved.package, SOURCE)
        self.assertEqual(saved.android["boot_a"], b"A" * (96 * BLOCK))
        self.assertEqual(tx.check_state(io, saved), "converted")
        self.downloads += 1
        self.events.append("download")
        try:
            yield self.package
        finally:
            self.events.append("unmounted")

    def install(self, *, source=SOURCE, erase=True, mirror=True, acquire=None, model=None):
        local.install(model or self.model, source, Mock(), acquire or self.acquire,
                      erase_android=erase, change_boot_a=mirror)

    def test_disjoint_fixed_extents_cover_all_old_userdata_except_backup_and_marker(self):
        self.assertGreaterEqual(local.ARCHIVE, tx.PAYLOAD + (283 << 30))
        self.assertLessEqual(local.END, tx.TAIL)
        self.assertGreaterEqual(local.END - local.ARCHIVE, 192 * M + sum(gpt.FILES.values()) + BLOCK)
        self.assertEqual(local.CACHE + local.CACHE_BYTES, tx.ROOT)
        self.assertEqual(local.CACHE_BYTES, 64 << 30)
        self.assertGreater(local.CACHE, gpt.USER_OFFSET)
        pos = gpt.USER_OFFSET
        ranges = (*local.ERASE, (local.ARCHIVE, local.END - local.ARCHIVE), (tx.PENDING, BLOCK))
        for at, n in sorted(ranges):
            self.assertEqual(at, pos)
            self.assertEqual(n % BLOCK, 0)
            pos += n
        self.assertEqual(pos, gpt.BACKUP_OFFSET)

    def test_backup_survives_success_and_cache_is_scrubbed_before_boot(self):
        self.io.data[local.ARCHIVE] = b"?" * BLOCK  # old Android, checked before use
        self.install()
        self.assertLess(self.events.index(local.ARCHIVE), self.events.index("erase"))
        self.assertLess(self.events.index(tx.PENDING), self.events.index("erase"))
        self.assertLess(self.events.index("erase"), self.events.index(gpt.BACKUP_OFFSET))
        self.assertLess(self.events.index("refresh"), self.events.index("download"))
        self.assertEqual(self.events[-7:], ["unmounted", "guard", "erase", "guard", "boot_a", "boot_b", tx.PENDING])
        self.assertEqual(self.zeroes[-1], (local.CACHE, local.CACHE_BYTES))
        self.assertEqual(self.io.read(tx.PENDING, BLOCK), tx.center.ZERO)
        saved = local.read_backup(self.io, self.io.identity)
        self.assertEqual(saved.tables["gpt-primary.before"], self.io.pair[0])
        self.assertEqual(saved.android["boot_a"], b"A" * (96 * BLOCK))
        self.assertEqual(saved.android["boot_b"], b"B" * (96 * BLOCK))
        self.assertEqual(self.io.read(tx.TAIL, BLOCK)[:8], b"ICEMNT02")

    def test_no_clear_before_consent_stock_and_readback(self):
        for kw in (dict(erase=False), dict(erase=1), dict(source="bad"), dict(mirror=False),
                   dict(model=dict(self.model, session="different"))):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.install(**kw)
        self.io.android["boot_a"] = b"other"
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.zeroes)
        self.assertFalse([e for e in self.events if type(e) is int])

    def test_no_conversion_of_existing_or_unknown_layout(self):
        self.io.write(0, bytes(6 * BLOCK))
        self.model["disk"] = digest(b"".join(self.inventory()[2]))
        self.events.clear()
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse([e for e in self.events if type(e) is int])
        self.assertFalse(self.zeroes)

    def test_bad_local_readback_stops_before_erase_or_gpt(self):
        write = self.io.write

        def corrupt(off, data):
            result = write(off, data)
            if off == local.ARCHIVE:
                self.io.data[off] = b"!" * BLOCK
            return result

        self.io.write = corrupt
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.zeroes)
        self.assertNotIn(tx.PENDING, self.events)
        self.assertEqual(self.inventory()[2], self.io.pair)

    def test_every_gpt_boundary_and_resuming_before_first_erase(self):
        for at in (gpt.BACKUP_OFFSET, gpt.DISK_BYTES - BLOCK, 2 * BLOCK, BLOCK, tx.ROOT):
            with self.subTest(at=at):
                self.io.fail = at
                with self.assertRaises(OSError):
                    self.install()
                self.restart()
                self.assertEqual(local.inspect(self.model), dict(source_id=SOURCE, mirror=True))
                self.assertFalse(self.events)
        self.install()
        self.assertNotIn(gpt.BACKUP_OFFSET, self.events)
        self.assertEqual(self.zeroes.count((local.CACHE, local.CACHE_BYTES)), 1)

    def test_erasure_interruption_and_failed_download_can_resume_without_repartition(self):
        self.io.zero = Mock(side_effect=Loss())
        with self.assertRaises(Loss):
            self.install()
        self.assertEqual(self.inventory()[2], self.io.pair)
        self.restart()
        self.io.zero = self.zero
        with self.assertRaises(OSError):
            self.install(acquire=Mock(side_effect=OSError("network")))
        self.restart()
        self.assertEqual(local.inspect(self.model)["source_id"], SOURCE)
        self.install()
        self.assertNotIn(gpt.BACKUP_OFFSET, self.events)
        self.assertEqual(self.events.count("erase"), 1)

    def test_renewed_account_after_data_publish_can_resume_only_same_base(self):
        self.io.fail = tx.TAIL + tx.center.PROOF
        with self.assertRaises(OSError):
            self.install()
        self.restart()
        first = self.io.read(tx.DATA, BLOCK)
        self.assertEqual(first, self.package.metadata[:BLOCK])
        other, changed, _ = tx.clean.build(seed(3), tx.clean.root_header(), seed(4))
        with patch.object(self, "package", replace(self.package, metadata=other, present=changed)):
            with self.assertRaises(ValueError):
                self.install()
        self.assertNotIn(tx.DATA, self.events)
        meta, present, _ = tx.clean.build(seed(1), tx.clean.root_header(), seed(5))
        self.assertNotEqual(present, self.package.present)
        self.assertEqual(first, meta[:BLOCK])
        self.package = replace(self.package, metadata=meta, present=present)
        self.install()
        self.assertEqual(self.io.read(tx.PAYLOAD + (283 << 30) - BLOCK, BLOCK), b"\x05" * BLOCK)

    def test_bad_backup_marker_source_and_foreign_gpt_block_resume(self):
        with self.assertRaises(OSError):
            self.install(acquire=Mock(side_effect=OSError("offline")))
        self.restart()
        for off in (local.ARCHIVE, local.ARCHIVE + BLOCK, tx.PENDING, BLOCK):
            data = self.io.data[off]
            self.io.data[off] = b"?" * BLOCK
            with self.subTest(off=off), self.assertRaises(ValueError):
                self.install()
            self.io.data[off] = data
        with self.assertRaises(ValueError):
            self.install(source=OTHER)
        self.io.data[gpt.USER_OFFSET] = b"x" * BLOCK
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.downloads)
        self.assertFalse([x for x in self.events if x not in ("guard", "refresh")])

    def test_no_reuse_of_another_installers_pending_plan(self):
        self.model["resume"] = True
        self.assertIsNone(local.inspect(self.model))
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.events)

    def test_bad_package_identity_and_cleanup_failure_leave_marker(self):
        with patch.object(self, "package", SimpleNamespace(identity=OTHER)):
            with self.assertRaises(ValueError):
                self.install()
        self.restart()
        self.io.zero = Mock(side_effect=OSError("cache cleanup"))
        with self.assertRaises(OSError):
            self.install()
        self.assertNotIn("boot_a", self.events)
        self.assertNotIn("boot_b", self.events)
        self.restart()
        self.assertEqual(local.inspect(self.model)["source_id"], SOURCE)

    def test_reject_mismatched_signed_manifest_and_torn_publication_before_boot(self):
        with patch.object(self, "package", replace(self.package, proof=b"another release")):
            with self.assertRaises(ValueError):
                self.install()
        self.assertNotIn(tx.ROOT, self.events)
        self.restart()

        def scrub(off, n, progress):
            self.zero(off, n, progress)
            self.io.data[tx.ROOT] = tx.center.ZERO

        self.io.zero = scrub
        with self.assertRaises(ValueError):
            self.install()
        self.assertNotIn("boot_a", self.events)
        self.assertNotIn("boot_b", self.events)
        self.assertEqual(self.io.read(tx.PENDING, BLOCK)[:8], b"ICEPEND1")

    def test_refuse_changed_memory_plan_before_any_archive_write(self):
        tables = gpt.prepare(*self.io.pair, **tx.GEOMETRY)
        tables["gpt-backup.after"] = tables["gpt-backup.before"]
        with patch.object(gpt, "prepare", return_value=tables), self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.events)

    def test_resume_after_a_uses_original_mirror_and_never_rewrites_a(self):
        replace = self.io.replace

        def cut(key, data):
            if key == "boot_b":
                raise Loss()
            replace(key, data)

        with patch.object(self.io, "replace", side_effect=cut), self.assertRaises(Loss):
            self.install()
        self.restart()
        self.assertFalse(self.model["mirror"])
        self.assertTrue(local.inspect(self.model)["mirror"])
        with self.assertRaises(ValueError):
            self.install(mirror=False)
        self.install()
        self.assertNotIn("boot_a", self.events)
        self.assertIn("boot_b", self.events)


class WorkspaceTests(unittest.TestCase):
    """Simulate kernel responses and paths. No tool is invoked."""

    def setUp(self):
        self.run = self.mock(local.sp, "run")
        self.controls = self.mock(local.fcntl, "ioctl")
        self.sync = self.mock(local.os, "fsync")
        self.pread = self.mock(local.os, "pread")
        self.fstat = self.mock(local.os, "fstat")
        self.fstat.return_value = SimpleNamespace(st_mode=stat.S_IFBLK, st_dev=5, st_ino=12, st_rdev=2048)
        self.saved = local.Saved(gpt.prepare(*fixture.stock(), **tx.GEOMETRY), dict(boot_a=b"a", boot_b=b"b"),
                                 digest(b"boot table"), SOURCE)

    def mock(self, target, name, **kw):
        return self.enterContext(patch.object(target, name, **kw))

    def test_preflight_cannot_write_or_allocate_a_loop(self):
        files = self.mock(local, "Path")
        files.side_effect = lambda path: {
            "/proc/cmdline": Mock(read_text=lambda: "gpt ice.abl_unlocked=1"),
            "/proc/filesystems": Mock(read_text=lambda: "nodev tmpfs\n ext4\n"),
            "/run": Mock(is_mount=lambda: True),
            "/etc/mke2fs.conf": Mock(is_file=lambda: True),
            local.MKFS: Path(local.MKFS), local.FSCK: Path(local.FSCK),
        }[path]
        self.mock(local, "_unused", return_value=(Path("/dev/loop2"), 7))
        self.run.return_value = SimpleNamespace(returncode=0, stdout=b"mke2fs e2fsck", stderr=b"")
        access = self.mock(local.os, "access", return_value=True)
        self.assertTrue(local.preflight())
        self.assertEqual([event.args[0] for event in self.run.call_args_list],
                         [[local.MKFS, "-V"], [local.FSCK, "-V"]])
        access.return_value = False
        with self.assertRaises(ValueError):
            local.preflight()
        self.controls.assert_not_called()
        self.pread.assert_not_called()

    def test_free_loops_ignore_bound_wrong_and_duplicate_nodes(self):
        sys, dev = MagicMock(), MagicMock()
        self.mock(local, "SYS", new=sys)
        self.mock(local, "DEV", new=dev)
        nodes, devices = [], {}
        for i, (number, size, bound, mode) in enumerate((
            (0, "0", False, stat.S_IFBLK), (0, "0", False, stat.S_IFBLK),
            (2, "8", False, stat.S_IFBLK), (3, "0", True, stat.S_IFBLK),
            (4, "0", False, stat.S_IFREG), (5, "0", False, stat.S_IFBLK),
        )):
            node = MagicMock()
            node.name = f"loop{i}"
            props = {
                "loop": Mock(exists=Mock(return_value=bound)),
                "size": Mock(read_text=Mock(return_value=size)),
                "dev": Mock(read_text=Mock(return_value=f"7:{number}")),
            }
            node.__truediv__.side_effect = props.__getitem__
            nodes.append(node)
            path = devices[node.name] = Mock()
            path.lstat.return_value = SimpleNamespace(st_mode=mode, st_rdev=local.os.makedev(7, number))
        sys.glob.return_value = nodes
        dev.__truediv__.side_effect = devices.__getitem__
        self.assertEqual([d for _, d in local.free_loops()], [local.os.makedev(7, n) for n in (0, 5)])
        self.assertEqual(local._unused()[0], devices["loop0"])
        sys.glob.return_value = []
        with self.assertRaises(ValueError):
            local._unused()
        self.controls.assert_not_called()
        self.run.assert_not_called()

    def test_loop_uses_exclusive_disk_fd_and_only_the_final_64_gib(self):
        values = (5, 12, 2048, local.CACHE, local.CACHE_BYTES, 2, 0, 0, 4)
        self.controls.side_effect = [None, local.INFO.pack(*values),
                                     struct.pack("Q", local.CACHE_BYTES), struct.pack("I", BLOCK)]
        local._bind(11, 52, 2)
        first = self.controls.call_args_list[0].args
        self.assertEqual(first[:2], (11, 0x4C0A))
        data = first[2]
        self.assertEqual(len(data), 304)
        self.assertEqual(struct.unpack_from("<II", data), (52, BLOCK))
        self.assertEqual(local.INFO.unpack_from(data, 8), (0, 0, 0, local.CACHE, local.CACHE_BYTES, 0, 0, 0, 4))
        self.assertEqual(data[-64:], bytes(64))
        for index in range(len(values)):
            wrong = list(values)
            wrong[index] += 1
            self.controls.side_effect = [None, local.INFO.pack(*wrong)]
            with self.subTest(index=index), self.assertRaises(ValueError):
                local._bind(11, 52, 2)
        self.run.assert_not_called()

    def _superblock(self):
        buf = bytearray(1024)
        buf[56:58] = b"\x53\xef"
        buf[104:120] = local.uuid.UUID(bytes=bytes.fromhex(self.saved.token())[:16], version=4).bytes
        struct.pack_into("<I", buf, 4, local.CACHE_BYTES // BLOCK)
        struct.pack_into("<I", buf, 24, 2)
        struct.pack_into("<II", buf, 224, 8, 0)
        return bytes(buf)

    def test_preserve_owned_cache_only_after_fsck_and_superblock_recheck(self):
        self.pread.return_value = self._superblock()
        for code in (0, 1, 2, 8, -9):
            self.run.reset_mock()
            self.run.return_value = SimpleNamespace(returncode=code)
            if code in (0, 1):
                local._filesystem(14, Path("/dev/loop2"), self.saved)
            else:
                with self.assertRaises(ValueError):
                    local._filesystem(14, Path("/dev/loop2"), self.saved)
            self.run.assert_called_once()
            self.assertEqual(self.run.call_args.args[0], [local.FSCK, "-p", Path("/dev/loop2")])

    def test_unknown_or_external_journal_is_never_replayed(self):
        for offset in (56, 104, 4, 24, 336, 208, 224, 228):
            bad = bytearray(self._superblock())
            bad[offset] ^= 1
            self.pread.side_effect = [bytes(bad), self._superblock()]
            self.run.reset_mock()
            local._filesystem(14, Path("/dev/loop3"), self.saved)
            self.run.assert_called_once()
            command = self.run.call_args.args[0]
            self.assertEqual(command[0], local.MKFS)
            self.assertEqual(command[-1], Path("/dev/loop3"))
            self.assertIn("nodiscard", command)

    def test_cache_only_after_backup_and_unmount_on_error(self):
        io = Mock(fd=42, cache_active=False)
        root = Mock()
        root.stat.return_value = SimpleNamespace(st_dev=7, st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        root.is_mount.side_effect = [True, False]
        loop = self.mock(local, "_loop", return_value=contextlib.nullcontext((55, "/dev/loop1", 7)))
        self.mock(local, "_filesystem")
        self.mock(local, "_resume", return_value="converted")
        backup = self.mock(local, "read_backup", return_value=Mock(token=lambda: OTHER))
        self.mock(local.tempfile, "mkdtemp", return_value="/run/mock")
        self.mock(local, "Path", return_value=root)
        with self.assertRaises(ValueError), local.workspace(io, self.saved):
            self.fail("unchecked backup")
        loop.assert_not_called()
        backup.return_value = self.saved
        with self.assertRaises(OSError), local.workspace(io, self.saved) as directory:
            self.assertIs(directory, root)
            root.chmod.assert_called_once_with(0o700)
            raise OSError("download interrupted")
        self.assertIn("rw,nodev,nosuid,noexec,noatime", self.run.call_args_list[0].args[0])
        self.assertEqual(self.run.call_args_list[-1].args[0], [local.UMOUNT, root])
        root.rmdir.assert_called_once()


if __name__ == "__main__":
    unittest.main()
