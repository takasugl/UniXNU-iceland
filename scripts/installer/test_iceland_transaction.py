# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the complete fixed-offset transaction without a block device."""

from dataclasses import replace
import struct
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

import iceland_transaction as t
import iceland_stock_gpt as gpt
import iceland_media as media
from iceland_layout import BLOCK
from iceland_probe import digest
from test_iceland_stock_gpt import stock
from test_iceland_clean import seed


class Disk:
    def __init__(self):
        self.data = {}
        self.events = []
        self.android = {"boot_a": b"A" * (96 * BLOCK), "boot_b": b"B" * (96 * BLOCK)}
        self.fail = ""
        self.corrupt = False
        self.pair = stock()
        for off, data in zip((0, gpt.BACKUP_OFFSET), self.pair):
            self.write(off, data)
        self.events.clear()

    def guard(self):
        self.events.append("guard")

    def read(self, off, n):
        assert off % BLOCK == 0 and n % BLOCK == 0
        data = b"".join(self.data.get(i, bytes(BLOCK)) for i in range(off, off + n, BLOCK))
        if self.corrupt and off == t.ROOT + BLOCK:
            return b"!" * n
        return data

    def write(self, off, data):
        assert off % BLOCK == len(data) % BLOCK == 0
        if self.fail == off:
            self.fail = ""
            raise OSError("power loss")
        self.events.append(off)
        for n in range(0, len(data), BLOCK):
            self.data[off + n] = bytes(data[n : n + BLOCK])
        return len(data)

    def sync(self):
        pass

    def zero(self, off, n, progress):
        assert (off, n) in ((gpt.USER_OFFSET, gpt.OLD_ANDROID_BYTES), (33352 * BLOCK, 64 << 20))
        self.events.append("erase")
        for pos in list(self.data):
            if off <= pos < off + n:
                del self.data[pos]

    def boot(self, k):
        return self.android[k]

    def replace(self, k, data):
        self.events.append(k)
        self.android[k] = data
        if self.fail == k:
            self.fail = ""
            self.android[k] = b"damaged"
            raise OSError("failed boot write")

    def refresh(self, tables):
        assert gpt.state(tables, self.read, **t.GEOMETRY) == "converted"
        self.events.append("refresh")


class TransactionTests(unittest.TestCase):
    def setUp(self):
        disk = self.disk = Disk()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        block = t.clean.root_header() + b"D" * BLOCK
        (root / "ROOT.img").write_bytes(block)
        self.pin(t.probe, "BOOT_BYTES", 96 * BLOCK)
        self.pin(t.boot, "M", BLOCK)
        self.pin(media, "ROOT_SIZE", len(block))
        self.pin(media, "ROOT_SHA", digest(block))
        self.pin(t.boot, "STOCK_A_SHA256", digest(disk.android["boot_a"]))
        self.pin(t.boot, "STOCK_B_SHA256", digest(disk.android["boot_b"]))
        changes, present, profile = t.clean.build(seed(1), t.clean.root_header(), seed(2))
        kit = b"K" * BLOCK
        plan = t.boot.FirstBoot(
            b"B" * (96 * BLOCK),
            b"C" * (96 * BLOCK),
            dict(
                kit_size=len(kit),
                kit_sha256=digest(kit),
                origin_sha256=t.boot.STOCK_B_SHA256,
                write_boot_a=True,
                boot_a_sha256=t.boot.STOCK_B_SHA256,
                boot_b_sha256=digest(b"C" * (96 * BLOCK)),
            ),
        )
        self.package = media.Media(root, b"proof", b"s" * 64, kit, changes, present, plan, digest(b"package"), "123456ABCD")
        info = dict(disk.android, boot_table=digest(b"board"))
        saved = t.Saved(
            gpt.prepare(*disk.pair, **t.GEOMETRY), info, info["boot_table"], self.package.identity
        )
        saved.write(root)
        self.saved = t.load_backup(root, info, saved.token())
        self.options = dict(backup_token=saved.token(), erase_android=True, change_boot_a=True)

    def pin(self, obj, name, value):
        p = patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def run_install(self, **options):
        t.install(self.disk, self.saved, self.package, lambda message: None, **dict(self.options, **options))

    def test_fresh_to_resident(self):
        self.run_install()
        d = self.disk
        self.assertEqual(d.events[-3:], ["boot_a", "boot_b", t.PENDING])
        self.assertLess(d.events.index("refresh"), d.events.index(t.ROOT))
        self.assertEqual(d.read(t.ROOT, BLOCK), t.clean.root_header())
        self.assertEqual(d.read(t.PAYLOAD + ((283 << 30) - BLOCK), BLOCK), b"\x02" * BLOCK)
        self.assertEqual(d.read(t.TAIL, BLOCK)[:8], b"ICEMNT02")
        self.assertEqual(d.read(t.TAIL + t.center.FACTORY, 96 * BLOCK), b"B" * (96 * BLOCK))
        self.assertEqual(d.read(t.PENDING, BLOCK), bytes(BLOCK))
        before = d.events.copy()
        with self.assertRaises(ValueError):
            self.run_install()
        self.assertEqual(d.events, before)

    def test_preflight_fail_closed(self):
        for arg in [
            dict(backup_token=None),
            dict(erase_android=False),
            dict(erase_android=1),
            dict(change_boot_a=False),
        ]:
            with self.assertRaises(ValueError):
                self.run_install(**arg)
            self.assertFalse(self.disk.events)
        self.disk.android["boot_a"] = bytes(BLOCK)
        with self.assertRaises(ValueError):
            self.run_install()
        self.assertFalse(self.disk.events)

    def test_replaced_backup_rejected(self):
        root = self.package.directory
        (root / t.BACKUP / "boot_b").write_bytes(bytes(BLOCK))
        with self.assertRaises(ValueError):
            t.load_backup(root, self.saved.android, self.saved.token())

    def test_power_loss_after_backup_gpt_then_resume(self):
        self.disk.fail = 2 * BLOCK
        with self.assertRaises(OSError):
            self.run_install()
        self.assertEqual(t.check_state(self.disk, self.saved), "partial")
        self.run_install()
        self.assertEqual(self.disk.events.count("erase"), 2)
        self.assertEqual(self.disk.events[-2], "boot_b")

    def test_pending_before_first_gpt_write_is_bound_to_same_backup(self):
        disk = self.disk
        disk.fail = gpt.BACKUP_OFFSET
        with self.assertRaises(OSError):
            self.run_install()
        self.assertEqual(gpt.state(self.saved.tables, disk.read, **t.GEOMETRY), "stock")
        self.assertEqual(disk.read(t.PENDING, BLOCK), self.saved.marker())
        original = self.saved
        self.saved = t.Saved(
            gpt.prepare(*disk.pair, **t.GEOMETRY), original.android, original.boot_table, original.package
        )
        disk.events.clear()
        with self.assertRaisesRegex(ValueError, "禁止覆盖"):
            self.run_install(backup_token=self.saved.token())
        self.assertEqual(disk.events, [])
        self.assertEqual(disk.read(t.PENDING, BLOCK), original.marker())
        self.saved = original
        self.run_install()
        self.assertEqual(disk.read(t.PENDING, BLOCK), bytes(BLOCK))
        t.boot.verify_readback(self.package.target, disk.boot("boot_a"), disk.boot("boot_b"))

    def test_power_loss_after_a_readback_resumes_from_original_usb_backup(self):
        class PowerLoss(BaseException):
            """A reset cannot run the normal I/O exception rollback handler."""

        disk = self.disk
        replace = disk.replace

        def interrupt(name, data):
            if name == "boot_b":
                raise PowerLoss()
            replace(name, data)

        with patch.object(disk, "replace", side_effect=interrupt), self.assertRaises(PowerLoss):
            self.run_install()
        self.assertEqual(disk.events[-1], "boot_a")
        self.assertNotIn("boot_b", disk.events)
        self.assertEqual(disk.boot("boot_a"), self.package.target.boot_a)
        self.assertEqual(disk.boot("boot_b"), self.saved.android["boot_b"])
        self.assertEqual(disk.read(t.PENDING, BLOCK), self.saved.marker())

        # The next Linux session sees identical A/B images. Reconstruct the
        # original plan from the external backup, never the new A contents.
        identity = dict(disk.android, boot_table=self.saved.boot_table, boot_session="next")
        self.saved = t.load_backup(self.package.directory, identity, self.options["backup_token"])
        self.assertNotEqual(self.saved.android["boot_a"], disk.boot("boot_a"))
        self.assertEqual(t.check_state(disk, self.saved), "converted")
        disk.events.clear()
        with self.assertRaises(ValueError):
            self.run_install(change_boot_a=False)
        self.assertFalse(disk.events)
        disk.fail = "boot_b"
        with self.assertRaisesRegex(ValueError, "保留已完成的 A 槽副本"):
            self.run_install()
        self.assertEqual([x for x in disk.events if x in t.BOTH], ["boot_b", "boot_b"])
        self.assertEqual(t.check_state(disk, self.saved), "converted")
        disk.events.clear()
        self.run_install()
        self.assertNotIn("erase", disk.events)
        for offset in (BLOCK, 2 * BLOCK, gpt.BACKUP_OFFSET, gpt.DISK_BYTES - BLOCK):
            self.assertNotIn(offset, disk.events)
        self.assertEqual([x for x in disk.events if x in t.BOTH], ["boot_b"])
        self.assertEqual(disk.events[-2:], ["boot_b", t.PENDING])
        self.assertEqual(disk.read(t.PENDING, BLOCK), bytes(BLOCK))
        t.boot.verify_readback(self.package.target, disk.boot("boot_a"), disk.boot("boot_b"))

    def test_other_plan_refused_after_interruption(self):
        self.disk.fail = t.DATA
        with self.assertRaises(OSError):
            self.run_install()
        self.disk.data[t.PENDING] = bytes(BLOCK)
        with self.assertRaises(ValueError):
            self.run_install()
        self.assertNotIn("boot_a", self.disk.events)

    def test_bad_os_readback_prevents_boot(self):
        self.disk.corrupt = True
        with self.assertRaises(ValueError):
            self.run_install()
        self.assertNotIn("boot_a", self.disk.events)
        self.assertEqual(self.disk.read(t.ROOT, BLOCK), bytes(BLOCK))

    def test_boot_write_failure_restores_b_then_a(self):
        self.disk.fail = "boot_b"
        with self.assertRaisesRegex(ValueError, "已回读原引导"):
            self.run_install()
        self.assertEqual(self.disk.events[-4:], ["boot_a", "boot_b", "boot_b", "boot_a"])
        self.assertEqual(self.disk.android["boot_a"], b"A" * (96 * BLOCK))
        self.assertEqual(self.disk.android["boot_b"], b"B" * (96 * BLOCK))
        self.run_install()
        self.assertEqual(self.disk.events.count("erase"), 2)


class RestorePreflightTests(unittest.TestCase):
    """Signed synthetic first installations. The inspection adapter has no writable methods."""

    def setUp(self):
        from test_iceland_origin import OriginTests

        f = self.fixture = OriginTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        raw, sig = f.sign()
        self.enterContext(patch.object(t.probe, "BOOT_BYTES", len(f.f.b)))
        self.package = SimpleNamespace(proof=raw, signature=sig, target=f.boot, kit=f.kit)
        self.original = dict(boot_a=f.f.a, boot_b=f.f.b, boot_table=digest(b"boot LUN"))
        self.disk = Disk()
        self.disk.android = dict(boot_a=f.f.a, boot_b=f.f.b)
        self.io = SimpleNamespace(read=self.disk.read, boot=self.disk.boot, identity=dict(
            model="OPD2513", slot="b", boot_environment="uboot-ram", boot_table=self.original["boot_table"],
            **t.GEOMETRY
        ))
        self.tables = gpt.prepare(*self.disk.pair, **t.GEOMETRY)
        self.usb_id = digest(raw + sig + t.up._canonical({"fixture": 1}))

    def install_fixture(self, *, onboard=False, package_id=None, mirrored=False):
        import iceland_local as local

        disk, f = self.disk, self.fixture
        if mirrored:
            self.original["boot_a"] = disk.android["boot_a"] = f.f.b
        saved = (local.Saved if onboard else t.Saved)(
            self.tables, self.original, self.original["boot_table"],
            package_id or (digest(self.package.proof) if onboard else self.usb_id),
        )
        if onboard:
            disk.identity = self.io.identity
            local._save(disk, saved)
        else:
            saved.write(f.root)
        disk.write(0, saved.tables["gpt-primary.after"])
        disk.write(gpt.BACKUP_OFFSET, saved.tables["gpt-backup.after"])
        disk.write(t.ROOT, t.clean.root_header())
        header = struct.pack("<8sIIQ32sI", b"SHNGDATA", 1, 64, t.clean.layout.DATA_PAGES,
                             bytes.fromhex(f.f.sid), 2)
        disk.write(t.DATA, (header + struct.pack("<I", zlib.crc32(header))).ljust(BLOCK, b"\0"))
        disk.write(t.DATA + BLOCK, b"\x01".ljust(BLOCK, b"\0"))
        t._resident(disk, saved, self.package)
        disk.android = dict(boot_a=f.boot.boot_a, boot_b=f.boot.boot_b)
        disk.write(t.PENDING, t.center.ZERO)
        disk.events.clear()
        return saved

    def check_usb(self):
        return t.restore_preflight(self.io, self.fixture.pub, usb_root=self.fixture.root)

    def test_real_geometry_is_required_before_any_restore_read(self):
        self.install_fixture()
        for updated in (dict(disk_bytes=gpt.DISK_BYTES * 2), dict(sector_size=512), dict(disk_bytes=None)):
            with patch.dict(self.io.identity, updated), patch.object(self.io, "read") as read:
                with self.assertRaises(ValueError):
                    self.check_usb()
                read.assert_not_called()

    def test_usb_matches_original_record_not_mutable_data_or_network_id(self):
        saved = self.install_fixture()
        self.assertNotEqual(saved.package, digest(self.package.proof))
        self.disk.data[t.DATA + BLOCK] = b"\x05".ljust(BLOCK, b"\0")
        report = self.check_usb()
        self.assertTrue(report["verified"])
        self.assertEqual(report["backup_source"], "usb")
        self.assertFalse(report["writes_enabled"] or report["data_backed_up"] or report["android_restore_supported"])
        self.assertFalse(self.disk.events)

    def test_installed_adapter_rereads_live_identity_and_never_uses_a_legacy_install(self):
        import iceland_fresh as fresh

        self.install_fixture(onboard=True)
        model = dict(self.io.identity, mode="live", fresh_origin=True, boot_session="test",
                     boot_gpt_sha256=self.io.identity["boot_table"])
        parts = {"boot_a": Path("a"), "boot_b": Path("b"), "unixnu": Path("disk/16")}

        def read(node, off, length):
            if node == Path("disk"):
                return self.disk.read(off, length)
            self.assertEqual((off, length), (0, t.probe.BOOT_BYTES))
            return self.disk.boot({Path("a"): "boot_a", Path("b"): "boot_b"}[node])

        with patch.object(t.probe, "_block", side_effect=read), \
                patch.object(t.probe, "_devices", return_value=parts), \
                patch.object(t.probe, "_live", return_value=(model.copy(), {})) as identity:
            with self.assertRaises(ValueError):
                fresh.check_original(dict(model, fresh_origin=False), self.fixture.pub)
            identity.assert_not_called()
            self.assertTrue(fresh.check_original(model, self.fixture.pub)["verified"])
            identity.side_effect = [(model, {}), (dict(model, boot_session="changed"), {})]
            with self.assertRaises(ValueError):
                fresh.check_original(model, self.fixture.pub)
        self.assertFalse(self.disk.events)

    def test_onboard_mirrored_a_and_changed_archive(self):
        import iceland_local as local

        self.install_fixture(onboard=True, mirrored=True)
        report = local.restore_preflight(self.io, self.fixture.pub)
        self.assertEqual(report["backup_source"], "onboard")
        self.assertFalse(report["writes_enabled"])
        self.disk.data[local.ARCHIVE + BLOCK] = t.center.ZERO
        with self.assertRaises(ValueError):
            local.restore_preflight(self.io, self.fixture.pub)
        self.assertFalse(self.disk.events)

    def test_onboard_rejects_consistently_replaced_package_id(self):
        import iceland_local as local

        self.install_fixture(onboard=True, package_id=self.usb_id)
        with patch.object(local, "read_backup") as read:
            with self.assertRaises(ValueError):
                local.restore_preflight(self.io, self.fixture.pub)
            read.assert_not_called()
        self.assertFalse(self.disk.events)

    def test_legacy_and_usb_installs_never_probe_the_onboard_archive(self):
        import iceland_local as local

        self.install_fixture()
        original = self.io.read

        def bounded(off, size):
            self.assertTrue(off + size <= local.ARCHIVE or off >= local.END)
            return original(off, size)

        self.io.read = bounded
        self.check_usb()
        for changes in ({}, {t.TAIL + t.center.PERSONAL: t.center.ZERO}, {t.ROOT: t.center.ZERO}):
            with patch.dict(self.disk.data, changes), self.assertRaises(ValueError):
                local.restore_preflight(self.io, self.fixture.pub)

    def test_state_change_during_validation_stops_the_check(self):
        self.install_fixture()
        read = self.io.read
        for target in (0, t.PENDING, t.TAIL + t.center.RECORD, t.TAIL + t.center.PROOF):
            calls = 0

            def change(off, size):
                nonlocal calls
                if off == target:
                    calls += 1
                    if calls > 1:
                        return b"?" * size
                return read(off, size)

            self.io.read = change
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.check_usb()
        self.assertFalse(self.disk.events)

    def test_other_boot_lun_or_converted_gpt_even_with_valid_checksums(self):
        self.install_fixture()
        with patch.dict(self.io.identity, boot_table=digest(b"another boot LUN")), self.assertRaises(ValueError):
            self.check_usb()
        for other in (stock(2), stock()):
            # The second case has the same before-GPT but a different generated unixnu GUID.
            plan = gpt.prepare(*other, **t.GEOMETRY)
            self.disk.write(0, plan["gpt-primary.after"])
            self.disk.write(gpt.BACKUP_OFFSET, plan["gpt-backup.after"])
            self.disk.events.clear()
            with self.assertRaises(ValueError):
                self.check_usb()
            self.assertFalse(self.disk.events)

    def test_reject_unfinished_install_corrupt_origin_and_changed_boot(self):
        s = self.install_fixture()
        record = t.center.pack(replace(s, package=digest(b"other plan")).manifest())
        proof = bytearray(self.disk.data[t.TAIL + t.center.PROOF])
        proof[4] ^= 1
        for off, data in (
            (t.PENDING, s.marker()), (t.TAIL + t.center.RECORD, record),
            (t.TAIL + t.center.PROOF, t.center.pack(proof[:-32])),
            (t.TAIL + t.center.FACTORY, t.center.ZERO), (t.TAIL + t.center.KIT, t.center.ZERO),
            (t.TAIL, t.center.ZERO), (t.TAIL + t.center.PERSONAL, t.center.ZERO),
            (t.DATA, t.center.ZERO), (t.ROOT, b"SHNGDATA".ljust(BLOCK, b"\0")),
        ):
            with self.subTest(off=off), patch.dict(self.disk.data, {off: data}), self.assertRaises(
                (ValueError, t.up.UpdateError)
            ):
                self.check_usb()
        for name in t.BOTH:
            with patch.dict(self.disk.android, {name: self.fixture.f.a}), self.assertRaises(ValueError):
                self.check_usb()
        self.assertFalse(self.disk.events)
