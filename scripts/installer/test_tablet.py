# SPDX-License-Identifier: BSD-2-Clause-Patent
"""In-memory wizard tests. All I/O boundaries and the worker thread are simulated."""

import contextlib
import unittest
from itertools import combinations
from pathlib import Path
from unittest.mock import Mock, call, patch

try:
    import tablet as ui
except ModuleNotFoundError as err:
    if err.name != "PIL":
        raise
    ui = None


class Worker:
    """Queue results synchronously. The UI still has to drain the real result queue."""

    def __init__(self, *, target, args, daemon):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


@unittest.skipIf(ui is None, "Pillow is required for UI tests")
class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.guard = contextlib.ExitStack()
        self.addCleanup(self.guard.close)
        self.guards = []
        for obj, name in (
            (ui.subprocess, "run"),
            (ui.os, "sync"),
            (ui.center.probe, "_live"),
            (ui.center.probe, "_identity"),
            (ui.center, "Store"),
            (ui.wifi, "_interface"),
            (ui.up.urllib.request, "build_opener"),
            (ui.up, "_openssl"),
            (ui, "font"),
        ):
            self.guards.append(
                self.guard.enter_context(
                    patch.object(obj, name, create=True, side_effect=AssertionError("unexpected real I/O"))
                )
            )
        self.addCleanup(self.assert_no_io)
        self.guard.enter_context(patch.object(ui.threading, "Thread", Worker))
        self.guard.enter_context(patch.object(ui.secrets, "token_hex", return_value="fixture"))
        self.clock = self.mock(ui.time, "monotonic", 50.0)
        self.now = self.mock(ui, "local_now", ui.datetime(2026, 12, 26, tzinfo=ui.CHINA))
        self.charge = self.mock(ui.center, "battery_percent", 82)
        self.status = self.mock(ui.wifi, "status", "")
        self.link = self.mock(ui.wifi, "connected_band", "")
        self.real_sync = ui.sync_network_clock
        self.sync_time = self.mock(ui, "sync_network_clock", False)
        self.scan = self.mock(ui.wifi, "scan", [])
        self.connect = self.mock(ui.wifi, "connect", "192.0.2.7")
        self.check = self.mock(ui.up, "check", {"status": "unpublished"})
        self.package = {
            "version": 37,
            "directory": "/run/fixture",
            "sha256": "a" * 64,
            "status": "verified",
        }
        self.verify = self.mock(ui.up, "verify", self.package)
        self.download = self.mock(ui.up, "stage", dict(self.package, status="staged"))
        self.mount = self.mock(ui, "mounted", None)
        self.mount.side_effect = lambda **options: contextlib.nullcontext((Path("/mock"), "8:1"))
        self.provision = self.mock(ui.center, "provision_files", ({"size": 8192}, b"", b""))
        self.verify_backup = self.mock(ui.center.backup, "verify_backup", {})
        self.direct = self.mock(ui, "OFFLINE", None)
        self.direct.is_dir.return_value = True
        self.deploy = self.mock(ui, "DEPLOY", None)
        self.deploy.is_dir.return_value = True
        self.usage = self.guard.enter_context(patch("shutil.disk_usage"))
        self.usage.return_value.free = 250 << 20
        self.app = ui.App(preview=True)
        # Exercise the real draw code and hitboxes, without reading host font files.
        self.app.text = Mock()
        self.store = Mock(public_key="pinned-key")
        self.base = dict(self.app.model, alternate=32, occupied=False, owned=False, consumed=False)
        self.installed = dict(self.base, ready=True, owned=True)
        self.trial = dict(self.installed, trial=True, alternate=37)
        self.store.inspect.return_value = self.base
        self.store.read.return_value = ui.center.ZERO
        self.store.backup.return_value = {"current_backup": True, "manifest_sha256": "backup-sha"}
        self.store.install.return_value = self.installed
        self.store.restore_loader.return_value = self.base
        self.store.stage.return_value = self.trial
        self.store.finish.return_value = self.installed

    def mock(self, obj, key, value):
        return self.guard.enter_context(patch.object(obj, key, return_value=value))

    def assert_no_io(self):
        for blocked in self.guards:
            blocked.assert_not_called()

    def mock_mode(self, *, operator=True, model=None):
        a = self.app
        a.preview = False
        a.operator = operator
        a.store = self.store
        a.model = dict(self.base if model is None else model)
        a.package = self.package
        a.checked = True
        self.store.inspect.return_value = a.model
        return a

    def visible(self):
        a = self.app
        a.draw()
        # main() sets this only after the first frame of the dialog is displayed.
        if a.needs_hold() and a.confirm_since is None:
            a.confirm_since = self.clock.return_value
        visible = {key: box for box, key in a.hits}
        self.assertEqual(len(visible), len(a.hits))
        self.assertNotIn("more", visible)
        for left, top, right, bottom in visible.values():
            self.assertTrue(0 <= left < right < ui.W and 0 <= top < bottom < ui.H)
        if a.busy or a.confirm or a.ssid or a.editing or a.clock_input is not None:
            self.assertNotIn("reboot", visible)
        else:
            self.assertEqual(visible.get("reboot"), ui.REBOOT_RECT)
        return visible

    def point(self, key):
        hits = self.visible()
        self.assertIn(key, hits)
        left, top, right, bottom = hits[key]
        return ((left + right) // 2, (top + bottom) // 2)

    def press(self, key, *, held=0, origin=None, elapsed=None):
        point = self.point(key)
        self.clock.return_value += held if elapsed is None else elapsed
        self.app.tap(*point, held=held, origin=point if origin is None else origin)

    def drain(self):
        a = self.app
        self.assertIsNotNone(a.busy)
        self.assertFalse(self.visible())
        for _ in range(16):
            a.receive()
            if a.busy is None:
                self.assertTrue(a.results.empty())
                return
            self.assertFalse(self.visible())
        self.fail("wizard did not return from its worker")

    def route(self, *keys):
        for key in keys:
            self.press(key)
            if self.app.busy:
                self.drain()

    def assert_no_writes(self):
        for op in ("install", "stage", "restore_loader", "finish"):
            getattr(self.store, op).assert_not_called()
        self.assertFalse(any(c.kwargs.get("write") for c in self.mount.call_args_list))

    def stock_wizard(self, operator, *, usb_resume=False):
        a = self.mock_mode(operator=operator)
        a.live_inventory = True
        a.checked = False
        model = dict(fresh=True, slot="b", unlocked=True, mirror=True, boot_environment="uboot-ram", resume=usb_resume,
                     layout=self.base["layout"])
        self.mock(ui.first.fresh, "inspect", model)
        self.mock(ui.first.fresh, "armed", operator)
        backend = self.mock(
            ui.first.fresh, "process", dict(identity="fixture", online=False, usb="disk", mirror=True, code="123456ABCD")
        )
        self.route("probe", "advance")
        if not operator and not usb_resume:
            self.assertNotIn("skip", self.visible())
            self.route("preview-offline")
            self.assertEqual((a.page, a.choice), (ui.REVIEW, "direct"))
            self.visible()
            backend.assert_not_called()
            return a, backend
        self.route("skip")
        self.assertEqual(a.page, ui.VERSIONS)
        self.assertEqual(a.choice, "local")
        self.assertFalse(self.store.mock_calls)
        self.assertNotIn("install", self.visible())
        self.route("verify-stock")
        self.assertEqual(a.page, ui.REVIEW)
        self.assertNotIn("first", self.visible())
        self.assertNotIn("confirm", backend.call_args.kwargs)
        return a, backend

    def test_measured_capacity_is_inline_and_cannot_enable_installation(self):
        a = self.mock_mode()
        a.live_inventory = True
        a.checked = False
        a.snapshot = ("stale",) * 3
        probe = self.mock(ui.first.fresh, "inspect", None)
        for status, android in (("unqualified", 188 << 30), ("insufficient", None)):
            size = (488 if android else 224) << 30
            probe.return_value = dict(capacity_only=True, slot="b", writes_enabled=False,
                                      layout=dict(profile=status, old_android_bytes=size,
                                                  android_bytes=android, macos_bytes=300 << 30))
            self.route("probe")
            self.assertFalse(a.checked or a.writable() or a.snapshot or a.package)
            self.assertEqual(set(self.visible()), {"reboot", "probe"})
            text = repr(a.rows)
            self.assertIn("488.00 GiB" if android else "224.00 GiB", text)
            self.assertIn("188.00 GiB" if android else "不足", text)
            self.assertEqual(a.history[-1], "layout-unqualified" if android else "capacity-insufficient")
            self.assertNotIn("512 GB", text)
            self.assertFalse(self.store.mock_calls)
            for cmd in ("first", "verify-stock", "verify-direct", "external"):
                with self.assertRaises(ValueError):
                    a.work(cmd)
        self.assert_no_writes()

    def test_android_space_is_separate_from_device_size_in_review(self):
        a, _ = self.stock_wizard(False)
        self.assertIn("491.52 GB", repr(a.rows))
        self.assertIn("457.76 GiB", repr(a.rows))
        self.assertIn("157.76 GiB", repr(a.rows))
        self.assertIn("300 GiB", repr(a.rows))
        self.assertIn("157.76 GiB", repr(a.text.call_args_list))
        self.assertNotIn("512 GB", repr(a.text.call_args_list))
        self.assert_no_writes()

    def test_first_install_consent_and_hold(self):
        a, backend = self.stock_wizard(True)
        self.route("erase-consent", "first")
        self.assertIn("boot_a", a.confirm[2][1])
        self.press("accept", held=1.99)
        self.assertEqual(backend.call_count, 1)
        self.route("dismiss", "back", "verify-stock")
        self.assertFalse(a.erasure)
        self.assertNotIn("first", self.visible())
        self.route("erase-consent", "first")
        self.press("accept", held=2.25)
        self.drain()
        self.assertEqual(a.page, ui.DONE)
        self.assertEqual(backend.call_args.kwargs["confirm"]["identity"], "fixture")
        self.assertEqual(backend.call_count, 3)
        self.assert_no_writes()

    def test_first_install_readonly_and_disjoint_routes(self):
        a, backend = self.stock_wizard(False, usb_resume=True)
        self.assertNotIn("erase-consent", self.visible())
        for cmd in ui.WRITES | {"external", "offline", "online", "check"}:
            with self.assertRaises(ValueError):
                a.work(cmd)
        self.route("finish")
        self.assertEqual(a.page, ui.DONE)
        self.assertEqual(backend.call_count, 1)
        self.assert_no_writes()

    def test_stock_readonly_offline_stays_on_the_unified_plan(self):
        a, backend = self.stock_wizard(False)
        a.text.reset_mock()
        self.visible()
        steps = [(c.args[2], c.kwargs["bold"]) for c in a.text.call_args_list if c.args[1] == 104]
        self.assertEqual(steps, [("检查", False), ("联网", False), ("方案", True), ("完成", False)])
        self.assertIn("299 GiB", repr(a.text.call_args_list))
        self.assertNotIn("使用安装 U 盘", repr(a.text.call_args_list))
        self.assertFalse(a.account or a.package or a.erasure)
        self.assertNotIn("first", self.visible())
        self.route("back", "preview-offline", "finish")
        self.assertEqual(a.page, ui.DONE)
        backend.assert_not_called()
        self.assert_no_writes()

    def online_wizard(self, resume=False):
        a = self.mock_mode()
        a.live_inventory = True
        a.checked = False
        self.mock(ui.first.fresh, "inspect", dict(fresh=True, unlocked=True, mirror=True, layout=self.base["layout"],
                                                  resume=resume, local_resume=resume))
        self.mock(ui.first.fresh, "armed", True)
        self.mock(ui.first.online, "available", True)
        self.status.return_value = "192.0.2.1"
        self.route("probe", "advance", "continue-online")
        self.assertEqual(a.choice, "direct")
        self.assertEqual(a.page, ui.VERSIONS)
        self.assertNotIn("verify-stock", self.visible())
        self.assertNotIn("join", self.visible())
        return a, self.mock(ui.first.online, "process", dict(identity="fixture", direct=True, mirror=True))

    def fill(self, key, value):
        self.route("field-" + key, *("type" + ch for ch in value), "save-field")

    def test_online_happy_path_and_no_cleartext_in_draw(self):
        a, backend = self.online_wizard()
        self.route("region-en_US")
        self.fill("name", "alice")
        self.fill("password", "secret99")
        self.fill("repeat", "secret99")
        self.route("verify-direct")
        self.assertEqual(a.page, ui.REVIEW)
        self.assertNotIn("secret99", repr((a.text.call_args_list, a.package, a.model, a.history)))
        self.assertNotIn("first", self.visible())
        self.route("erase-consent", "first")
        self.press("accept", held=2.2)
        self.drain()
        self.assertEqual(a.page, ui.DONE)
        self.assertFalse(a.account)
        self.assertFalse(a.secret)
        self.assertEqual(backend.call_count, 2)
        self.assertEqual(backend.call_args.kwargs["region"], "en_US")
        self.assertEqual(backend.call_args.kwargs["password"], "secret99")
        self.assertTrue(backend.call_args.kwargs["confirm"]["direct"])
        self.mount.assert_not_called()

    def test_online_password_mismatch_back_and_network_failure(self):
        a, backend = self.online_wizard()
        self.fill("name", "alice")
        self.fill("password", "secret99")
        self.fill("repeat", "different")
        self.route("verify-direct")
        self.assertTrue(a.failure)
        backend.assert_not_called()
        self.assertFalse(a.account.get("password"))
        self.fill("password", "secret99")
        self.fill("repeat", "secret99")
        backend.side_effect = ValueError("检查失败")
        self.route("verify-direct")
        self.assertTrue(a.failure)
        self.assertNotIn("first", self.visible())
        self.assertFalse(a.account.get("repeat"))
        self.route("back")
        self.assertFalse(a.account)
        self.assertEqual(a.page, ui.WIFI)

    def test_online_resume_cannot_switch_to_usb(self):
        a, _ = self.online_wizard(True)
        self.route("back")
        self.assertNotIn("skip", self.visible())
        self.assertNotIn("first", self.visible())
        self.assertEqual(a.page, ui.WIFI)

    def test_stock_failure_never_falls_back_to_formatting(self):
        a = self.mock_mode()
        a.live_inventory = True
        a.checked = False
        self.mock(ui.first.fresh, "inspect", None).side_effect = ValueError("unknown layout")
        self.route("probe")
        self.assertFalse(a.checked)
        self.assertEqual(set(self.visible()), {"probe", "reboot"})
        self.assertFalse(self.store.mock_calls)

    def test_reopen_stock_origin_without_legacy_uninstall(self):
        a = self.mock_mode(model=dict(self.installed, fresh_origin=True))
        a.package = None
        a.page = ui.VERSIONS
        keys = set(self.visible())
        self.assertIn("review", keys)
        self.assertNotIn("external", keys)
        self.assertNotIn("uninstall", keys)
        self.assertNotIn("first", keys)
        self.assertEqual(ui.version_label(a.model, 32), "首装版本")
        self.route("review", "finish")
        self.assert_no_writes()

    def test_first_install_reports_only_the_backup_it_checked(self):
        a = self.mock_mode(model=dict(self.installed, fresh_origin=True))
        self.store._owner.return_value = dict(kit=ui.center.digest(ui.center.ZERO).hex(), size=4096,
                                             base=ui.center.digest(ui.center.ZERO).hex())
        check = self.mock(ui.first.fresh, "check_original", dict(verified=True, backup_source="onboard"))
        a.start("probe")
        self.drain()
        self.assertIn("本机", a.rows[2][2])
        self.assertTrue(a.checked)
        check.side_effect = ui.first.fresh.tx.ExternalBackupRequired()
        a.start("probe")
        self.drain()
        self.assertIn("U 盘", a.rows[2][2])
        self.assertEqual(a.rows[2][1], "info")
        check.side_effect = ValueError("mismatch")
        a.start("probe")
        self.drain()
        self.assertFalse(a.checked)
        self.assertEqual(set(self.visible()), {"probe", "reboot"})
        self.assert_no_writes()

    def test_preview_no_real_actions(self):
        self.route("advance", "scan", "skip", "pick-candidate", "review", "finish")
        self.assertEqual(self.app.page, ui.DONE)
        self.press("reboot")
        self.assertEqual(set(self.visible()), {"dismiss", "accept"})
        self.press("accept", held=2)
        self.assertIsNone(self.app.confirm)
        self.assertIsNone(self.app.busy)
        for key in ui.WRITES | {"external", "reboot", "probe", "join", "offline", "check"}:
            with self.assertRaises(ValueError):
                self.app.work(key)
        self.assertFalse(self.store.mock_calls)
        self.scan.assert_not_called()

    def test_home_only_offers_recheck_or_continue_alongside_reboot(self):
        a = self.mock_mode()
        for model, checked, actions in (
            (self.base, False, {"probe", "reboot"}),
            (self.base, True, {"advance", "reboot"}),
            (self.installed, False, {"probe", "reboot"}),
            (self.installed, True, {"advance", "reboot"}),
            (self.trial, True, {"advance", "reboot"}),
        ):
            with self.subTest(ready=model["ready"], trial=model["trial"], checked=checked):
                a.model, a.checked = model, checked
                self.assertEqual(set(self.visible()), actions)
                a.action("more")
                self.assertEqual(a.page, ui.HOME)
                self.assertIsNone(a.busy)
        self.assert_no_writes()

    def test_maintenance_actions_are_inline_only_for_installed_versions(self):
        a = self.mock_mode()
        self.route("advance", "skip")
        self.assertEqual(a.page, ui.VERSIONS)
        self.assertFalse((ui.WRITES | {"external"}) & self.visible().keys())
        self.route("back", "back")
        a.model = dict(self.installed, active=36, alternate=35)
        self.route("advance", "skip")
        self.assertEqual(a.page, ui.VERSIONS)
        # Exercise the densest version screen, with a local package and an online update.
        a.network = {"version": 38, "sha256": "b" * 64}
        self.direct.is_dir.return_value = False
        hits = self.visible()
        self.assertTrue({"external", "rollback", "factory", "review"} <= hits.keys())
        for (first, box), (second, other) in combinations(hits.items(), 2):
            self.assertTrue(
                box[2] < other[0] or other[2] < box[0] or box[3] < other[1] or other[3] < box[1],
                f"overlapping targets: {first}, {second}",
            )
        self.assert_no_writes()

    def test_repeat_taps_after_page_changes_cannot_open_reboot(self):
        a = self.mock_mode(operator=False)
        self.assertEqual(ui.REBOOT_RECT, (1380, 45, 1614, 131))
        self.route("advance")
        # These two footer positions previously became reboot buttons on the next page.
        for action, target in (("back", ui.HOME), ("finish", ui.DONE)):
            with self.subTest(action=action):
                if action == "finish":
                    self.route("advance", "skip", "review")
                point = self.point(action)
                a.tap(*point)
                a.tap(*point)  # Still showing the old frame.
                self.assertEqual(a.page, target)
                hits = self.visible()
                if target == ui.DONE:
                    self.assertLess(hits["home"][2], ui.W // 2)
                a.tap(*point)
                self.assertIsNone(a.confirm)
                self.assertIsNone(a.busy)
                self.assertEqual(a.page, target)
        self.assert_no_writes()

    def test_reboot_requires_new_two_second_hold_and_release(self):
        a = self.mock_mode(operator=False)
        worker = self.mock(a, "work", ("mock reboot", {}))
        point = self.point("reboot")
        a.tap(*point)
        a.tap(*point)
        self.assertEqual(set(self.visible()), {"dismiss", "accept"})
        self.assertTrue(a.needs_hold())
        a.tap(*point)
        self.press("accept", held=2.1, elapsed=0.5)  # Started before the dialog was visible.
        self.press("accept", held=2.1, origin=point)
        self.press("accept", held=1.99)
        self.press("accept")
        self.assertTrue(a.short_press)
        self.assertTrue(a.needs_hold())
        accept = self.point("accept")
        self.clock.return_value += 2
        a.press_animation((*accept, 2))
        self.assertEqual(a.hold, 1)
        self.visible()
        worker.assert_not_called()
        a.tap(*accept, held=2, origin=accept)
        a.tap(*accept, held=2, origin=accept)
        self.drain()
        worker.assert_called_once_with("reboot", "", "", ())
        self.assertIsNone(a.confirm)
        self.assert_no_writes()

    def test_credential_dialog_and_pagination(self):
        a = self.app
        self.press("advance")
        self.assertEqual(a.page, ui.WIFI)
        a.networks = [{"ssid": str(i), "signal": -51, "security": ui.wifi.WPA2} for i in range(4)]
        a.networks[0]["security"] = "Open"
        self.assertNotIn("net0", self.visible())
        self.route("next", "prev", "next", "net3")
        self.assertNotIn("join", self.visible())
        self.assertNotIn("skip", self.visible())
        self.route("typea", "shift")
        for c in "B#C !DE":
            self.press("type" + c)
        self.assertEqual(a.secret, "aB#C !DE")
        self.press("delete")
        self.assertNotIn("join", self.visible())
        self.route("typeZ", "join")
        self.assertEqual((a.secret, a.ssid), ("", ""))
        self.route("net3", "typea", "dismiss")
        self.assertEqual((a.secret, a.ssid), ("", ""))

    def test_same_ssid_select_and_cancel_band(self):
        a = self.mock_mode(operator=False)
        self.scan.return_value = [dict(ssid="Example", security=ui.wifi.WPA2, signal=-40, freqs=f)
                                  for f in [(2412,), (5180, 5745)]]
        self.route("advance")
        with patch.object(a, "option", wraps=a.option) as option:
            self.visible()
            self.assertIn("2.4 GHz", option.call_args_list[0].args[2])
            self.assertIn("5 GHz", option.call_args_list[1].args[2])
        self.route("net0", "dismiss", "net1")
        self.link.return_value = "5 GHz"
        self.route(*("type" + c for c in "password"), "join")
        self.connect.assert_called_once_with("Example", "password", ui.wifi.WPA2, freqs=(5180, 5745))
        self.assertEqual(a.link_band, "5 GHz")
        self.assertEqual((a.ssid, a.secret, a.freqs), ("", "", ()))

    def test_no_raw_credential_error(self):
        a = self.mock_mode(operator=False)
        self.scan.return_value = [{"ssid": "Mock network", "signal": -42, "security": ui.wifi.WPA2}]
        self.connect.side_effect = RuntimeError("secret placeholder")
        self.route("advance", "net0", *("type" + c for c in "password"), "join")
        self.assertTrue(a.failure)
        self.assertNotIn("secret", a.message)
        self.assertEqual((a.secret, a.ssid, a.ip), ("", "", ""))

    def test_stock_readonly_join_previews_online_without_media_or_credentials(self):
        a = self.mock_mode(operator=False, model=dict(self.base, fresh=True, resume=False))
        self.scan.return_value = [dict(ssid="Example", security=ui.wifi.WPA2, signal=-40, freqs=(5180,))]
        self.sync_time.return_value = True
        self.route("advance")
        self.sync_time.assert_not_called()
        self.assertNotIn("preview-online", self.visible())
        self.route("net0", *("type" + c for c in "password"), "join")
        self.sync_time.assert_called_once_with()
        self.assertTrue(a.clock_synced)
        self.assertNotIn("continue-online", self.visible())
        self.assertNotIn("skip", self.visible())
        self.route("preview-online")
        self.assertEqual((a.page, a.choice), (ui.REVIEW, "direct"))
        self.assertFalse(a.package or a.account or a.erasure)
        self.assertNotIn("first", self.visible())
        self.assertNotIn("verify-direct", self.visible())
        self.route("back")
        self.assertEqual(a.page, ui.WIFI)
        self.route("preview-online", "finish")
        self.assertEqual(a.page, ui.DONE)
        self.assert_no_writes()

    def test_automatic_clock_only_changes_ram_session_on_good_sample(self):
        with (patch.object(ui.os, "geteuid", return_value=0),
              patch.object(ui.center.probe, "_identity", return_value={"boot_environment": "other-linux"}) as identity,
              patch.object(ui.time, "clock_settime", create=True) as setter,
              patch.object(ui.clock, "network_time", return_value=None) as sample):
            self.assertFalse(self.real_sync())
            sample.assert_not_called()
            identity.return_value = {"boot_environment": "uboot-ram"}
            self.assertFalse(self.real_sync())
            setter.assert_not_called()
            sample.return_value = 1800000000.5
            self.assertTrue(self.real_sync())
            setter.assert_called_once_with(ui.time.CLOCK_REALTIME, sample.return_value)
            setter.side_effect = PermissionError
            self.assertFalse(self.real_sync())

    def test_wrong_clock_requires_explicit_correction_before_https(self):
        a = self.mock_mode(operator=False)
        self.now.return_value = ui.datetime(1970, 4, 18, tzinfo=ui.CHINA)
        a.ip = "192.0.2.2"
        clock = self.guard.enter_context(patch.object(ui.time, "clock_settime", create=True))
        self.route("advance", "correct", *("digit" + c for c in "202602301100"))
        self.assertNotIn("apply-clock", self.visible())
        self.route("erase", "dismiss")
        self.assertIsNone(a.clock_input)
        self.assertNotIn("check", self.visible())
        clock.assert_not_called()
        self.check.assert_not_called()
        self.route("clock", *("digit" + c for c in "202612311159"))
        with (
            patch.object(ui.os, "geteuid", return_value=0),
            patch.object(ui.center.probe, "_identity", return_value={"boot_environment": "uboot-ram"}),
        ):
            self.press("apply-clock")
        clock.assert_called_once_with(
            ui.time.CLOCK_REALTIME, ui.datetime(2026, 12, 31, 11, 59, tzinfo=ui.CHINA).timestamp()
        )
        self.check.assert_not_called()
        self.assert_no_writes()
        self.route("skip")
        self.assertEqual(a.page, ui.VERSIONS)

    def test_read_only_second_gate(self):
        a = self.mock_mode(operator=False)
        a.snapshot = ("dir", "sha", "8:1")
        self.route("advance", "skip", "pick-candidate", "review")
        self.assertIn("finish", self.visible())
        self.assertFalse((ui.WRITES | {"external"}) & self.visible().keys())
        self.press("back")
        self.assertEqual(a.page, ui.VERSIONS)
        for model in (self.installed, dict(self.trial, consumed=True)):
            a.model = model
            self.assertFalse((ui.WRITES | {"external"}) & self.visible().keys())
            for key in ui.WRITES | {"external"}:
                with self.assertRaises(ValueError):
                    a.work(key)
        self.assertFalse(self.store.mock_calls)
        self.assert_no_writes()

    def test_automatic_local_only(self):
        a = self.mock_mode(operator=False)
        a.start("probe")
        self.drain()
        self.assertTrue(a.checked and a.ram_backup)
        self.assertIsNone(a.snapshot)
        self.assertEqual([r[1] for r in a.rows], ["ok"] * 4)
        self.store._empty.assert_called_once()
        self.store.backup.assert_called_once_with(Path("/run/Iceland-fixture"))
        self.verify.assert_called_once_with(self.direct, current=0, public_key=self.store.public_key)
        self.assertEqual(a.package["sha256"], self.package["sha256"])
        self.check.assert_not_called()
        self.scan.assert_not_called()
        self.mount.assert_not_called()
        self.assert_no_writes()

    def test_automatic_failure_blocks_every_write(self):
        a = self.mock_mode()
        for index, target in enumerate(
            (self.store.inspect, self.store._empty, self.store.backup, self.verify)
        ):
            with self.subTest(index=index):
                a.ram_backup = False
                target.side_effect = ValueError("mock rejection")
                a.start("probe")
                self.drain()
                target.side_effect = None
                self.assertFalse(a.checked)
                self.assertTrue(a.failure)
                self.assertEqual(a.rows[index][1], "bad")
                self.assertIsNone(a.package)
                self.assertNotIn("advance", self.visible())
                self.assertIn("probe", self.visible())
                self.assertFalse((ui.WRITES | {"external"}) & self.visible().keys())
                for key in ui.WRITES | {"external"}:
                    with self.assertRaises(ValueError):
                        a.work(key)
        self.assert_no_writes()

    def test_foreign_slot_or_wrong_source_blocks_before_backup(self):
        a = self.mock_mode()
        for changes in ({"slot": None}, {"slot": "a"}, {"boot_environment": "other-linux"}):
            self.store.inspect.return_value = dict(self.base, **changes)
            a.start("probe")
            self.drain()
            self.assertFalse(a.checked)
            self.assertNotIn("advance", self.visible())
        self.store.backup.assert_not_called()
        self.verify.assert_not_called()
        self.assert_no_writes()

    def test_dismissing_reboot_preserves_inline_maintenance_failure(self):
        a = self.mock_mode()
        counters = self.mock(ui.health, "storage", {"nonzero_pages": 32896, "page_bytes": 4096})
        self.store._empty.side_effect = ValueError("维护区域存在未知内容")
        a.start("probe")
        self.drain()
        self.assertTrue(a.failure)
        reason = a.message
        self.assertIn("未确认的数据", reason)
        self.assertEqual(a.history, ("space-occupied",))
        self.assertIn("128.5 MiB", a.rows[1][2])
        counters.assert_called_once_with(self.store)
        self.route("reboot", "dismiss")
        self.assertEqual(a.page, ui.HOME)
        self.assertTrue(a.failure)
        self.assertEqual(a.message, reason)
        a.text.reset_mock()
        self.assertEqual(set(self.visible()), {"probe", "reboot"})
        lines = [c.args[2] for c in a.text.call_args_list]
        self.assertEqual(lines.count(reason), 1)
        system = next(c for c in a.text.call_args_list if c.args[2] == ui.system_line(a.model))
        self.assertGreaterEqual(system.kwargs["limit"], 760)
        self.assertGreaterEqual(system.args[0] - system.kwargs["limit"], 408 + 3 * 28 + 30)
        self.store._empty.assert_called_once()
        self.store.backup.assert_not_called()
        self.assert_no_writes()

    def test_low_or_unknown_battery_locks_writes_but_readonly_can_inspect(self):
        a = self.mock_mode()
        for charge in (None, 0, 29):
            self.charge.return_value = charge
            a.start("probe")
            self.drain()
            self.assertFalse(a.checked)
            self.assertEqual(a.rows[0][1], "bad")
            self.assertNotIn("advance", self.visible())
            self.assertIn("30%", a.message)
            reason = a.message
            self.route("reboot", "accept", "dismiss")
            self.assertTrue(a.failure)
            self.assertEqual(a.message, reason)
            self.assertEqual(set(self.visible()), {"probe", "reboot"})
            for key in ui.WRITES | {"external"}:
                with self.assertRaises(ValueError):
                    a.work(key)
        self.store.backup.assert_not_called()
        self.charge.return_value = 30
        self.route("probe")
        self.assertTrue(a.checked)
        self.charge.return_value = None
        a.operator = False
        a.start("probe")
        self.drain()
        self.assertTrue(a.checked)
        self.assertFalse(a.writable())
        self.assert_no_writes()

    def test_fresh_install_without_provision_never_reaches_backup(self):
        a = self.mock_mode()
        self.deploy.is_dir.return_value = False
        a.start("probe")
        self.drain()
        self.assertFalse(a.checked)
        self.assertEqual(a.rows[1][1], "bad")
        self.assertNotIn("advance", self.visible())
        self.store.backup.assert_not_called()
        self.assert_no_writes()

    def test_ready_requires_verified_factory_and_kit_even_without_deploy(self):
        a = self.mock_mode(model=dict(self.trial, consumed=True))
        self.deploy.is_dir.return_value = False
        self.store._owner.return_value = {"size": 3, "kit": ui.center.digest(b"kit").hex()}
        self.store.read.side_effect = lambda pos, size: b"kit" if pos == ui.center.KIT else b"factory"
        with patch.object(ui.center, "SOURCE", ui.center.digest(b"wrong").hex()):
            a.start("probe")
            self.drain()
            self.assertFalse(a.checked)
            self.assertEqual(a.rows[1][1], "bad")
            self.assertEqual(set(self.visible()), {"probe", "reboot"})
            self.assertNotIn("confirm", self.visible())
        with patch.object(ui.center, "SOURCE", ui.center.digest(b"factory").hex()):
            self.route("probe")
            self.assertTrue(a.checked)
            self.assertIsNone(a.package)
            self.press("advance")
            self.assertEqual(a.page, ui.VERSIONS)
            self.assertIn("confirm", self.visible())
        self.assert_no_writes()

    def test_touch_deploy_requires_independent_backup_and_two_signatures(self):
        a = self.mock_mode()
        a.start("probe")
        self.drain()
        self.route("advance", "skip", "pick-candidate", "review")
        self.assertEqual(a.page, ui.REVIEW)
        self.assertNotIn("deploy", self.visible())
        self.route("external", "dismiss")
        self.mount.assert_not_called()
        self.route("external", "accept")
        self.assertEqual(a.snapshot, ("Iceland-fixture", "backup-sha", "8:1"))
        self.assertEqual(self.mount.call_args_list, [call(write=True), call(expected="8:1")])
        self.verify_backup.assert_called_once_with(Path("/mock/Iceland-fixture"), "backup-sha")
        self.press("deploy")
        self.store.install.assert_not_called()
        self.press("accept", held=2)
        self.drain()
        self.assertFalse(a.failure, a.message)
        self.assertEqual(a.page, ui.DONE)
        self.verify.assert_called_with(
            "/run/fixture", current=32, public_key="pinned-key", expected_sha256=self.package["sha256"]
        )
        self.store.install.assert_called_once_with(self.deploy, Path("/mock/Iceland-fixture"), "backup-sha")
        self.store.stage.assert_called_once_with("/run/fixture", expected_sha256=self.package["sha256"])
        self.assertTrue(a.model["trial"])
        self.assertIsNone(a.package)
        self.assertIsNone(a.snapshot)

    def test_failed_usb_readback_never_enables_install(self):
        a = self.mock_mode()
        self.verify_backup.side_effect = ValueError("bad readback")
        self.route("advance", "skip", "review", "external", "accept")
        self.assertTrue(a.failure)
        self.assertIsNone(a.snapshot)
        self.assertNotIn("install", self.visible())
        self.store.install.assert_not_called()

    def test_offline_package_changed_before_deployment(self):
        a = self.mock_mode()
        a.snapshot = ("mock", "hash", "8:1")
        self.verify.side_effect = ui.up.UpdateError("package changed")
        self.route("advance", "skip", "pick-candidate", "review", "deploy")
        self.press("accept", held=2.2)
        self.drain()
        self.assertTrue(a.failure)
        self.assertFalse(a.checked)
        self.assertEqual(a.page, ui.HOME)
        self.assertIsNone(a.package)
        self.assert_no_writes()

    def test_operator_requires_hold_inside_modal_and_can_cancel(self):
        a = self.mock_mode(model=self.installed)
        self.route("advance", "skip", "pick-candidate", "review", "stage")
        self.assertEqual(set(self.visible()), {"dismiss", "accept"})
        self.press("accept", held=1.99)
        self.assertTrue(a.short_press)
        self.press("accept", held=2.1, origin=(1, 1))
        self.assertTrue(a.needs_hold())
        self.press("dismiss")
        self.press("stage")
        self.press("accept", held=2.1, elapsed=0.5)
        self.assertTrue(a.needs_hold())
        self.assert_no_writes()
        a.press_animation((1000, 750, 1))
        self.assertAlmostEqual(a.hold, 0.5)
        a.press_animation(None)
        self.assertEqual(a.hold, 0)
        self.press("accept", held=2.5)
        self.assertFalse(self.visible())
        self.drain()
        self.assertEqual(a.page, ui.DONE)
        self.store.stage.assert_called_once_with("/run/fixture", expected_sha256=self.package["sha256"])

    def test_trial_confirmation_and_cancellation(self):
        a = self.mock_mode(model=self.trial)
        self.press("advance")
        self.assertEqual(a.page, ui.VERSIONS)
        self.scan.assert_not_called()
        self.assertNotIn("confirm", self.visible())
        self.route("cancel", "dismiss")
        self.assert_no_writes()
        a.model = dict(self.trial, consumed=True)
        self.press("confirm")
        self.press("accept")
        self.assert_no_writes()
        self.store.finish.return_value = dict(self.installed, active=37)
        self.press("accept", held=2)
        self.drain()
        self.store.finish.assert_called_once_with("confirm")
        self.assertEqual(a.model["active"], 37)

    def test_cancel_pending_trial_uses_only_cancel(self):
        a = self.mock_mode(model=self.trial)
        self.route("advance", "cancel")
        self.press("accept", held=2)
        self.drain()
        self.store.finish.assert_called_once_with("cancel")
        self.assertFalse(a.model["trial"])

    def test_usb_update_is_staged_in_ram(self):
        a = self.mock_mode(model=self.installed)
        a.package = None
        self.direct.is_dir.return_value = False
        self.route("advance", "skip", "pick-usb", "review")
        self.assertEqual(a.page, ui.REVIEW)
        self.assertEqual(a.package["version"], 37)
        self.mount.assert_called_once_with()
        self.download.assert_called_once_with(
            "/run/iceland-updates",
            current=32,
            public_key="pinned-key",
            offline=Path("/mock/Iceland-Update"),
        )
        self.assert_no_writes()

    def test_online_download_pins_checked_digest_and_rechecks_at_stage(self):
        a = self.mock_mode(model=self.installed)
        self.scan.return_value = [{"ssid": "Lab", "signal": -45, "security": ui.wifi.WPA2}]
        self.check.return_value = {"status": "available", "version": 38, "sha256": "b" * 64}
        self.download.return_value = {
            "status": "staged",
            "directory": "/run/next",
            "version": 38,
            "sha256": "b" * 64,
        }
        self.route("advance", "net0", *("type" + c for c in "abcdefgh"), "join", "check")
        self.assertEqual(a.page, ui.VERSIONS)
        self.check.assert_called_once_with(current=32, public_key="pinned-key")
        self.route("pick-download", "review")
        self.download.assert_called_once_with(
            "/run/iceland-updates", current=32, public_key="pinned-key", expected_sha256="b" * 64
        )
        self.assertEqual(a.page, ui.REVIEW)
        self.assertEqual(a.package["version"], 38)
        self.assert_no_writes()
        self.press("stage")
        self.press("accept", held=2)
        self.drain()
        self.store.stage.assert_called_once_with("/run/next", expected_sha256="b" * 64)

    def test_install_keep_does_not_stage_or_consume_package(self):
        a = self.mock_mode()
        self.route("advance", "skip", "pick-keep", "review", "external", "accept")
        self.assertIn("install", self.visible())
        self.press("install")
        self.press("accept", held=2)
        self.drain()
        self.assertEqual(a.page, ui.DONE)
        self.assertTrue(a.model["ready"])
        self.store.install.assert_called_once_with(self.deploy, Path("/mock/Iceland-fixture"), "backup-sha")
        self.store.stage.assert_not_called()

    def test_recovery_backup_and_confirmed_uninstall(self):
        a = self.mock_mode(model=self.installed)
        self.route("advance", "skip")
        self.assertEqual(a.page, ui.VERSIONS)
        self.assertNotIn("uninstall", self.visible())
        self.route("external", "accept", "uninstall", "dismiss")
        self.store.restore_loader.assert_not_called()
        self.press("uninstall")
        self.press("accept", held=2)
        self.drain()
        self.store.restore_loader.assert_called_once_with(Path("/mock/Iceland-fixture"), "backup-sha")
        self.assertFalse(a.model["ready"])
        self.assertEqual(a.page, ui.DONE)

    def test_rollback_and_factory_actions_are_distinct(self):
        a = self.mock_mode(model=dict(self.installed, active=38, alternate=37))
        for index, (command, expected) in enumerate((("rollback", 37), ("factory", 32)), 1):
            a.page = ui.HOME
            a.checked = True
            self.store.finish.return_value = dict(self.installed, active=expected, alternate=38)
            self.route("advance", "skip", command)
            self.assertTrue(a.needs_hold())
            self.press("accept", held=2)
            self.drain()
            self.assertEqual(a.page, ui.DONE)
            self.assertEqual(a.model["active"], expected)
            self.assertEqual(self.store.finish.call_count, index)
            self.store.finish.assert_called_with(command)

    def test_partial_deployment_must_return_to_recheck(self):
        a = self.mock_mode()
        self.store.stage.side_effect = ValueError("simulated failure")
        self.route("advance", "skip", "pick-candidate", "review", "external", "accept", "deploy")
        self.press("accept", held=2)
        self.drain()
        self.store.install.assert_called_once()
        self.store.stage.assert_called_once()
        self.assertFalse(a.checked)
        self.assertTrue(a.failure)
        self.assertEqual(a.page, ui.HOME)
        self.assertIn("试用准备未完成", a.message)
        self.assertIsNone(a.snapshot)
        self.assertNotIn("advance", self.visible())

    def test_download_hash_changed_stays_on_version_selection(self):
        a = self.mock_mode(model=self.installed)
        a.ip = "192.0.2.7"
        self.check.return_value = {"status": "available", "version": 38, "sha256": "b" * 64}
        self.download.side_effect = ui.up.UpdateError("release changed")
        self.route("advance", "check", "pick-download", "review")
        self.assertTrue(a.failure)
        self.assertEqual(a.page, ui.VERSIONS)
        self.assertEqual(a.choice, "keep")
        self.assertEqual(self.download.call_args.kwargs["expected_sha256"], "b" * 64)
        self.assert_no_writes()

    def test_release_disappears_without_substituting_existing_package(self):
        a = self.mock_mode(model=self.installed)
        a.ip = "192.0.2.7"
        self.check.return_value = {"status": "available", "version": 38, "sha256": "b" * 64}
        self.download.return_value = {"status": "unpublished"}
        self.route("advance", "check", "pick-download", "review")
        self.assertEqual(a.page, ui.VERSIONS)
        self.assertEqual(a.choice, "keep")
        self.assert_no_writes()


if __name__ == "__main__":
    unittest.main()
