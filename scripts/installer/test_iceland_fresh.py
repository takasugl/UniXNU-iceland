# SPDX-License-Identifier: BSD-2-Clause-Patent
"""No hardware access. Local fixture directories stand in for sysfs, /proc and USB."""

import contextlib
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import iceland_fresh as fresh
from iceland_stock_gpt import (
    ANDROID_BYTES,
    BACKUP_OFFSET,
    BLOCK,
    DISK_BYTES,
    OLD_ANDROID_BYTES,
    USER_OFFSET,
)
from test_iceland_stock_gpt import alter, stock

M = 1 << 20
B_OK = (1 << 50) | (1 << 54)


class Fixture(unittest.TestCase):
    def mock(self, obj, key, **args):
        return self.enterContext(patch.object(obj, key, **args))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lun = self.root / "ufs/sda"
        self.boot_lun = self.root / "ufs/sde"
        self.parts = {
            "userdata": self.lun / "sda15",
            "boot_a": self.boot_lun / "sde1",
            "boot_b": self.boot_lun / "sde2",
        }
        for number, folder in enumerate([*self.parts.values(), self.lun / "sda10"]):
            (folder / "holders").mkdir(parents=True)
            (folder / "partition").write_text("1")
            (folder / "dev").write_text(f"8:{number}")
        self.cmdline = self.root / "proc/cmdline"
        self.mountinfo = self.root / "proc/self/mountinfo"
        self.mountinfo.parent.mkdir(parents=True)
        self.cmdline.write_text("ice.abl_slot=b ice.abl_unlocked=1")
        self.mountinfo.write_text("1 2 0:1 / / rw - tmpfs tmpfs rw\n")
        self.flag = self.root / "etc/iceland/first-install"
        self.flag.parent.mkdir(parents=True)
        self.flag.write_bytes(b"OPD2513-stock-v1")
        self.operator = self.flag.with_name("operator-enabled")
        self.operator.write_bytes(b"v0.2")
        self.enterContext(patch.object(fresh.center, "OPERATOR", self.operator))
        self.enterContext(patch.object(fresh, "FLAG", self.flag))
        self.mock(fresh, "Path", side_effect=lambda p: self.root / str(p).lstrip("/"))
        self.os = self.mock(fresh, "os", spec=os)
        for name in ("O_RDONLY", "O_RDWR", "O_EXCL", "O_NOFOLLOW", "O_CLOEXEC", "makedev"):
            setattr(self.os, name, getattr(os, name))
        self.os.geteuid.return_value = 0
        self.os.open.return_value = 60
        self.os.fstat.return_value = SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=os.makedev(8, 2))
        self.os.pwrite.side_effect = lambda fd, data, off: len(data)
        self.os.statvfs.return_value = SimpleNamespace(f_bsize=4096, f_bavail=M)
        self.readonly = 1
        self.ioctl = self.mock(fresh, "fcntl").ioctl
        self.ioctl.side_effect = self.kernel
        self.mock(fresh, "time")
        self.charge = self.mock(fresh.center, "battery_percent", return_value=50)
        self.current = {"slot": "b", "boot_environment": "uboot-ram", "boot_session": "fixture"}
        self.identity = self.mock(fresh.probe, "_identity", side_effect=lambda: self.current.copy())
        self.devices = self.mock(fresh.probe, "_devices", return_value=self.parts)
        self.block = self.mock(fresh.probe, "_block", side_effect=AssertionError("unexpected read"))
        self.mock(fresh.center, "_read", side_effect=AssertionError("unexpected fd read"))
        self.mapping = self.mock(fresh.probe, "_check_mapping")
        self.mounted = self.mock(fresh, "mounted", side_effect=AssertionError("unexpected mount"))
        self.install = self.mock(fresh.tx, "install", side_effect=AssertionError("unexpected install"))
        self.io = fresh.Linux(dict(self.current, successful=True, unlocked=True), self.parts.copy())

    def kernel(self, fd, request, arg=None):
        if request == 0x80081272:
            return struct.pack("Q", DISK_BYTES)
        if request == 0x1268:
            return struct.pack("I", BLOCK)
        if request == 0x125E:
            return struct.pack("i", self.readonly)
        if request == 0x125D:
            self.readonly = struct.unpack("i", arg)[0]
            return 0
        if request in (0x127F, 0x125F, 0x1261):
            return 0
        raise AssertionError("unexpected ioctl")


class LinuxTests(Fixture):
    def test_offline_marker_blocks_legacy_install_and_maintenance(self):
        # Simulate a mixed image with all of the legacy authorizations present.
        marker = self.operator.with_name("volume-tools")
        store = fresh.center.Store(armed=True)
        self.mock(store, "_admit", return_value=(self.current, None))
        self.mock(fresh.center.os, "geteuid", return_value=0)
        for data in (b"OPD2513-volume-offline-v1", b"", None):
            if data is None:
                marker.symlink_to("missing")
            else:
                marker.write_bytes(data)
            self.assertFalse(fresh.armed())
            with self.assertRaises(ValueError):
                store._gate()
            with self.assertRaises(ValueError), store._file("unixnu", writable=True):
                self.fail("offline rehearsal admitted a writer")
            with self.assertRaises(ValueError):
                self.io.guard()
            marker.unlink()
        self.assertTrue(fresh.armed())
        self.assertEqual(store._gate(), (self.current, None))
        self.os.open.assert_not_called()

    def test_first_install_ignores_efi_and_never_chooses_between_two_data_volumes(self):
        pick = fresh.iceland_usb.choose_volume
        efi = ("efi", "8:100", "vfat")
        data = ("install", "8:101", "exfat")
        self.assertEqual(pick([efi, data], install=True), data)
        self.assertEqual(pick([efi], install=False), efi)
        for volumes in ([], [efi], [data, ("second", "8:110", "exfat")]):
            with self.assertRaises(ValueError):
                pick(volumes, install=True)
        with self.assertRaises(ValueError):
            pick([efi, data], install=False)

    def test_operator_flag_root_and_no_diagnostic_key_required(self):
        self.assertTrue(fresh.armed())
        self.os.geteuid.return_value = 501
        self.assertFalse(fresh.armed())
        self.os.geteuid.return_value = 0
        diag = self.flag.with_name("usb-host.pub")
        diag.touch()
        self.assertFalse(fresh.armed())
        diag.unlink()
        self.operator.write_bytes(b"bad")
        self.assertFalse(fresh.armed())
        self.operator.unlink()
        self.assertFalse(fresh.armed())
        target = self.root / "operator"
        target.write_bytes(b"v0.2")
        self.operator.symlink_to(target)
        self.assertFalse(fresh.armed())
        self.operator.unlink()
        self.operator.write_bytes(b"v0.2")
        self.flag.write_bytes(b"bad")
        self.assertFalse(fresh.armed())
        self.flag.unlink()
        self.flag.symlink_to(self.operator)
        self.assertFalse(fresh.armed())
        self.os.open.assert_not_called()

    def test_guard_refuses_session_slot_charge_and_in_use_partitions(self):
        self.io.guard()
        for key, value in (("slot", "a"), ("boot_environment", "other-linux"), ("boot_session", "other")):
            with patch.dict(self.current, {key: value}), self.assertRaises(ValueError):
                self.io.guard()
        for key in ("successful", "unlocked"):
            with patch.dict(self.io.identity, {key: False}), self.assertRaises(ValueError):
                self.io.guard()
        for charge in (None, 0, 49):
            self.charge.return_value = charge
            with self.assertRaises(ValueError):
                self.io.guard()
        self.charge.return_value = 50
        holder = self.lun / "sda10/holders/holder"
        holder.touch()
        with self.assertRaises(ValueError):
            self.io.guard()
        holder.unlink()
        self.mountinfo.write_text("1 2 8:3 / /metadata rw - ext4 metadata rw\n")
        with self.assertRaises(ValueError):
            self.io.guard()
        self.os.open.assert_not_called()

    def test_node_numbers_and_device_type_rechecked_after_open(self):
        node = self.parts["boot_b"]
        self.assertEqual(fresh._open(node, os.O_RDONLY), 60)
        self.assertEqual(self.os.open.call_args.args[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        for mode, number in ((stat.S_IFREG, 2), (stat.S_IFBLK, 1)):
            self.os.fstat.return_value = SimpleNamespace(st_mode=mode, st_rdev=os.makedev(8, number))
            with self.assertRaises(ValueError):
                fresh._open(node, os.O_RDONLY)
        self.assertEqual(self.os.close.call_args_list, [call(60), call(60)])

    def test_exclusive_validates_size_and_sector_and_closes_on_failure(self):
        opened = self.mock(fresh, "_open", return_value=51)
        with self.io.exclusive():
            self.assertEqual(self.io.fd, 51)
        opened.assert_called_once_with(self.lun, os.O_EXCL | os.O_RDWR)
        for responses in (
            [struct.pack("Q", DISK_BYTES - BLOCK)],
            [struct.pack("Q", DISK_BYTES), struct.pack("I", 512)],
        ):
            self.ioctl.side_effect = responses
            with self.assertRaises(ValueError), self.io.exclusive():
                self.fail("unexpected exclusive access")
            self.assertIsNone(self.io.fd)
        self.assertEqual(self.os.close.call_args_list, [call(51)] * 3)

    def test_only_aligned_macos_and_exact_gpt_blocks_are_writable(self):
        with self.assertRaises(ValueError):
            self.io.write(BLOCK, bytes(BLOCK))
        self.os.pwrite.assert_not_called()
        self.io.fd = 51
        first = fresh.tx.ROOT
        end = first + (300 << 30)
        for offset in (BLOCK, 2 * BLOCK, BACKUP_OFFSET, DISK_BYTES - BLOCK, first, end - BLOCK):
            self.assertEqual(self.io.write(offset, bytes(BLOCK)), BLOCK)
        self.os.pwrite.reset_mock()
        for offset, length in (
            (0, BLOCK),
            (BLOCK, 2 * BLOCK),
            (3 * BLOCK, BLOCK),
            (first - BLOCK, BLOCK),
            (first + 1, BLOCK),
            (first, 1),
            (first, 0),
            (first, fresh.media.STEP + BLOCK),
            (end - BLOCK, BLOCK * 2),
            (end, BLOCK),
            (BACKUP_OFFSET + BLOCK, BLOCK),
            (DISK_BYTES, BLOCK),
        ):
            with self.subTest(off=offset, n=length), self.assertRaises(ValueError):
                self.io.write(offset, bytes(length))
        self.os.pwrite.assert_not_called()

    def test_zero_only_exact_userdata_or_metadata_and_propagate_io_error(self):
        with self.assertRaises(ValueError):
            self.io.zero(USER_OFFSET, OLD_ANDROID_BYTES, Mock())
        self.io.fd = 51
        for off, size in ((0, BLOCK), (USER_OFFSET, ANDROID_BYTES), (33352 * BLOCK, 64 * M + BLOCK)):
            with self.assertRaises(ValueError):
                self.io.zero(off, size, Mock())
        self.ioctl.assert_not_called()
        for off, size in ((USER_OFFSET, OLD_ANDROID_BYTES), (33352 * BLOCK, 64 * M)):
            self.ioctl.reset_mock()
            self.io.zero(off, size, Mock())
            expected = off
            for event in self.ioctl.call_args_list:
                fd, command, arg = event.args
                self.assertEqual((fd, command), (51, 0x127F))
                start, length = struct.unpack("QQ", arg)
                self.assertEqual(start, expected)
                self.assertTrue(0 < length <= 1 << 30)
                self.assertEqual(length % BLOCK, 0)
                expected += length
            self.assertEqual(expected, off + size)
        self.ioctl.reset_mock()
        self.ioctl.side_effect = OSError("simulated failure")
        with self.assertRaises(OSError):
            self.io.zero(USER_OFFSET, OLD_ANDROID_BYTES, Mock())
        self.ioctl.assert_called_once()

    def test_boot_write_is_limited_to_explicit_slot_and_always_relocks(self):
        opened = self.mock(fresh, "_open", side_effect=[61, 62])
        self.enterContext(patch.object(fresh.probe, "BOOT_BYTES", 2 * M))
        image = bytes(2 * M)
        with self.assertRaises(ValueError):
            self.io.replace("boot_b", image)
        self.io.fd = 51
        for key, data in (("boot_b", b"x"), ("userdata", image), ("boot", image)):
            with self.assertRaises(ValueError):
                self.io.replace(key, data)
        opened.assert_not_called()
        self.io.replace("boot_b", image)
        self.assertEqual(
            opened.call_args_list,
            [call(self.parts["boot_b"], os.O_RDONLY), call(self.parts["boot_b"], os.O_RDWR | os.O_EXCL)],
        )
        self.assertEqual([c.args[2] for c in self.os.pwrite.call_args_list], [0, M])
        self.os.fsync.assert_called_once_with(62)
        self.assertEqual(self.readonly, 1)
        self.assertEqual(self.os.close.call_args_list, [call(62), call(61)])
        opened.side_effect = [61, 62]
        self.os.pwrite.side_effect = lambda fd, chunk, pos: len(chunk) - 1
        with self.assertRaises(ValueError):
            self.io.replace("boot_b", image)
        self.assertEqual(self.readonly, 1)
        self.assertEqual(self.os.close.call_args_list[-2:], [call(62), call(61)])

    def test_failed_boot_unlock_never_opens_writer(self):
        self.io.fd = 51
        opened = self.mock(fresh, "_open", return_value=60)
        self.enterContext(patch.object(fresh.probe, "BOOT_BYTES", M))
        self.ioctl.side_effect = lambda *args: struct.pack("i", 1)
        with self.assertRaises(ValueError):
            self.io.replace("boot_b", bytes(M))
        opened.assert_called_once_with(self.parts["boot_b"], os.O_RDONLY)
        self.os.pwrite.assert_not_called()
        self.assertIn(call(60, 0x125D, struct.pack("i", 1)), self.ioctl.call_args_list)

    def test_changed_kernel_mapping_after_rescan_blocks_progress(self):
        self.io.fd = 51
        opened = self.mock(fresh, "_open", return_value=60)
        tables = fresh.gpt.prepare(*stock(), **fresh.tx.GEOMETRY)
        self.devices.return_value = dict(self.parts, unixnu=self.lun / "sda16")
        (self.lun / "sda16").mkdir()
        (self.lun / "sda16/partition").write_text("16")
        self.mapping.side_effect = ValueError("wrong partition UUID")
        with self.assertRaises(ValueError):
            self.io.refresh(tables)
        self.assertNotIn("unixnu", self.io.parts)
        self.mapping.side_effect = None
        self.readonly = 0
        self.io.refresh(tables)
        self.assertEqual(self.readonly, 1)
        self.assertEqual({c.args[0].name for c in opened.call_args_list}, {"sda10", "sda15", "sda16"})
        self.assertEqual(self.ioctl.call_args_list.count(call(60, 0x125E, bytes(4))), 3)
        self.assertEqual(self.io.parts["unixnu"].parent, self.lun)
        self.assertEqual(self.mapping.call_args.args[2], ("userdata", "unixnu"))


class InventoryTests(Fixture):
    def setUp(self):
        super().setUp()
        self.pair = stock()
        self.pending = bytes(BLOCK)
        self.boot_a, self.boot_b = b"mock A", b"mock B"
        self.enterContext(patch.object(fresh.boot, "STOCK_B_SHA256", fresh.probe.digest(self.boot_b)))
        self.boot_table = SimpleNamespace(
            entries=[
                {"name": "boot_a", "flags": 0, "start": 1000},
                {"name": "boot_b", "flags": B_OK, "start": 379830},
            ],
            primary=b"boot-header",
            backup=b"boot-backup",
        )
        self.mock(fresh.probe, "read_gpt", return_value=self.boot_table)
        self.size = DISK_BYTES
        self.mock(fresh.probe, "_capacity",
                  side_effect=lambda node: self.size if node == self.lun else fresh.probe.BOOT_BYTES)
        self.check = self.mock(fresh.boot, "_stock")
        self.block.side_effect = self.read

    def read(self, node, off, size):
        return {
            (self.lun, 0, 6 * BLOCK): self.pair[0],
            (self.lun, self.size - 5 * BLOCK, 5 * BLOCK): self.pair[1],
            (self.lun, fresh.tx.PENDING, BLOCK): self.pending,
            (self.parts["boot_a"], 0, fresh.probe.BOOT_BYTES): self.boot_a,
            (self.parts["boot_b"], 0, fresh.probe.BOOT_BYTES): self.boot_b,
        }[node, off, size]

    def test_capacity_preview_reads_only_measured_edges_and_cannot_start_install(self):
        for blocks, first, state in ((fresh.gpt.DISK_BLOCKS * 2, fresh.gpt.USER_FIRST, "unqualified"),
                                     (fresh.gpt.DISK_BLOCKS // 2, fresh.gpt.USER_FIRST, "insufficient"),
                                     (fresh.gpt.DISK_BLOCKS, fresh.gpt.USER_FIRST + 256, "unqualified")):
            self.size = blocks * BLOCK
            self.pair = stock(blocks=blocks, user_first=first)
            self.block.reset_mock()
            model = fresh.inspect()
            self.assertEqual(model["layout"]["profile"], state)
            self.assertTrue(model["capacity_only"])
            self.assertFalse(model.get("fresh"))
            self.assertEqual(self.block.call_args_list,
                             [call(self.lun, 0, 6 * BLOCK), call(self.lun, self.size - 5 * BLOCK, 5 * BLOCK)])
            with self.assertRaises(ValueError):
                fresh.process(dict(model, fresh=True), "key", Mock())
            with self.assertRaises(ValueError):
                fresh.inventory()
        self.os.open.assert_not_called()
        self.check.assert_not_called()
        self.mounted.assert_not_called()
        self.install.assert_not_called()

    def test_malformed_or_unrecognized_table_never_reaches_tail(self):
        self.pending = fresh.center.pack(b"ICEPEND1" + b"x" * 32)
        p, b = stock()
        for self.pair in (alter(stock(), entry=(13 * 128 + 56, b"X")),
                          (p, stock(2)[1]), alter(stock(), header=(92, b"X")),
                          (p[:510] + b"X" + p[511:], b),
                          (p, b[:-BLOCK+30] + b"X" + b[-BLOCK+31:])):
            self.block.reset_mock()
            with self.assertRaises(ValueError):
                fresh.inspect()
            self.assertEqual(self.block.call_count, 2)
        self.check.assert_not_called()

    def converted(self):
        tables = fresh.gpt.prepare(*stock(), **fresh.tx.GEOMETRY)
        self.pair = tables["gpt-primary.after"], tables["gpt-backup.after"]
        self.parts["unixnu"] = self.lun / "sda16"

    def test_interrupted_table_requires_intact_record_and_never_claims_completed_layout(self):
        tables = fresh.gpt.prepare(*stock(), **fresh.tx.GEOMETRY)
        frames = fresh.gpt._frames(tables)
        for i, (_, pos) in enumerate(fresh.gpt._STEPS):
            cut = pos + (44 if i % 2 else 1941)
            snap = frames[i + 1][:cut] + frames[i][cut:]
            self.pair = snap[:6 * BLOCK], snap[6 * BLOCK:]
            self.pending = b"ICEPEND1" + bytes(BLOCK - 8)
            with self.assertRaises(ValueError):
                fresh.inspect()
            self.pending = fresh.center.pack(b"ICEPEND1" + b"x" * 32)
            self.assertTrue(fresh.inspect()["resume"])
        self.install.assert_not_called()

    def test_stock_inspection_does_not_mount_or_write_and_requires_unique_unlock_marker(self):
        result = fresh.inspect()
        self.assertTrue(result["fresh"] and result["unlocked"] and result["mirror"])
        self.assertFalse(result["resume"])
        self.assertEqual(result["layout"]["android_bytes"], 169395437568)
        self.assertEqual(result["layout"]["old_android_bytes"], 491519012864)
        self.assertEqual(result["layout"]["profile"], "fixed")
        self.assertEqual(self.check.call_count, 2)
        for args in (
            "",
            "ice.abl_unlocked=0",
            "ice.abl_unlocked=1 ice.abl_unlocked=1",
            "ice.abl_unlocked=1 ice.abl_unlocked=0",
        ):
            self.cmdline.write_text(args)
            self.assertFalse(fresh.inspect()["unlocked"])
        self.mounted.assert_not_called()
        self.os.open.assert_not_called()

    def test_wrong_slot_or_boot_attributes_rejected(self):
        self.current["slot"] = "a"
        with self.assertRaises(ValueError):
            fresh.inventory()
        self.current["slot"] = "b"
        for flags in (0, 1 << 50, 1 << 54, B_OK | 1 << 55):
            self.boot_table.entries[1]["flags"] = flags
            with self.assertRaises(ValueError):
                fresh.inventory()
        self.check.assert_not_called()

    def test_existing_install_is_ignored_and_interruption_needs_external_backup(self):
        self.converted()
        self.assertIsNone(fresh.inspect())
        self.pending = fresh.center.pack(b"ICEPEND1" + b"x" * 32)
        model = fresh.inspect()
        self.assertTrue(model["resume"])
        self.mounted.side_effect = lambda: contextlib.nullcontext((self.root, "8:99"))
        with self.assertRaises(ValueError):
            fresh.process(model, "mock-key", Mock())
        self.install.assert_not_called()

    def test_existing_system_cannot_be_redirected_to_a_fresh_install(self):
        self.converted()
        self.pair = alter(self.pair, entry=(4 * 128 + 48, struct.pack("<Q", 4)))
        self.assertIsNone(fresh.inspect())
        self.pending = fresh.center.pack(b"ICEPEND1" + b"x" * 32)
        with self.assertRaises(ValueError):
            fresh.inspect()
        self.check.assert_not_called()

    def test_preview_and_stale_confirmation_never_start_installation(self):
        model = fresh.inspect()
        self.mounted.side_effect = lambda: contextlib.nullcontext((self.root, "8:99"))
        target = SimpleNamespace(report={"write_boot_a": True})
        package = SimpleNamespace(identity="package", target=target, code="123456ABCD")
        self.mock(fresh.media, "verify", return_value=package)
        review = fresh.process(model, "mock-key", Mock())
        self.assertTrue(review["mirror"])
        self.assertEqual(review["layout"], model["layout"])
        with self.assertRaises(ValueError):
            fresh.process(model, "mock-key", Mock(), confirm=dict(review, layout={}))
        with self.assertRaises(ValueError):
            fresh.process(model, "mock-key", Mock(), confirm=dict(review, usb="8:98"))
        with self.assertRaises(ValueError):
            fresh.process(dict(model, session="different"), "mock-key", Mock(), confirm=review)
        self.os.open.assert_not_called()
        self.install.assert_not_called()

    def test_pending_after_b_commit_cannot_reenter_stock_installer(self):
        self.converted()
        self.pending = fresh.center.pack(b"ICEPEND1" + b"x" * 32)
        self.boot_b = b"other boot image"
        self.assertIsNone(fresh.inspect())
        self.install.assert_not_called()

    def test_local_resume_cannot_mount_or_replace_from_usb(self):
        self.pending = fresh.center.pack(b"ICEPEND1" + bytes(32) + b"ICELOCAL")
        model = fresh.inspect()
        self.assertTrue(model["resume"] and model["local_resume"])
        with self.assertRaises(ValueError):
            fresh.process(model, "mock-key", Mock())
        self.mounted.assert_not_called()
        self.install.assert_not_called()

    def test_resume_after_completed_a_uses_backup_and_revalidates_remounted_usb(self):
        original, _, pair, _ = fresh.inventory()
        tables = fresh.gpt.prepare(*pair, **fresh.tx.GEOMETRY)
        saved = fresh.tx.Saved(tables, original, original["boot_table"], "mock-package")
        self.pair = tables["gpt-primary.after"], tables["gpt-backup.after"]
        self.pending = saved.marker()
        self.parts["unixnu"] = self.lun / "sda16"
        self.boot_a = self.boot_b
        model = fresh.inspect()
        self.assertTrue(model["resume"])
        self.assertFalse(model["mirror"])
        (self.root / fresh.tx.BACKUP).mkdir()
        folder = self.root / "Iceland-Install"
        folder.mkdir()
        self.mounted.side_effect = lambda **kwargs: contextlib.nullcontext((self.root, "8:99"))
        self.mock(fresh.tx, "load_backup", return_value=saved)
        target = SimpleNamespace(report={"write_boot_a": True})
        chunks = Mock(side_effect=ValueError("USB contents changed"))
        package = SimpleNamespace(identity=saved.package, target=target, directory=folder, chunks=chunks,
                                  code="123456ABCD")
        verify = self.mock(fresh.media, "verify", return_value=package)
        review = fresh.process(model, "mock-key", Mock())
        self.assertEqual(review["layout"], fresh.gpt.validate(saved.tables))
        self.assertIs(verify.call_args.args[2], saved.android)
        self.assertTrue(review["mirror"])
        opened = self.mock(fresh, "_open", return_value=51)
        with self.assertRaisesRegex(ValueError, "USB contents changed"):
            fresh.process(model, "mock-key", Mock(), confirm=review)
        opened.assert_not_called()
        self.install.assert_not_called()
        chunks.side_effect = None
        chunks.return_value = [(0, b"verified")]
        self.install.side_effect = None
        fresh.process(model, "mock-key", Mock(), confirm=review)
        opened.assert_called_once_with(self.lun, os.O_EXCL | os.O_RDWR)
        self.install.assert_called_once()
        self.assertIs(self.install.call_args.args[1], saved)
        self.assertTrue(self.install.call_args.kwargs["change_boot_a"])
        self.assertEqual(self.install.call_args.kwargs["backup_token"], saved.token())
        self.assertFalse(any(c.kwargs.get("write") for c in self.mounted.call_args_list))


if __name__ == "__main__":
    unittest.main()
