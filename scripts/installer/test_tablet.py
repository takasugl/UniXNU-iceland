# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise UI hitboxes and actions without any physical input or disks."""

import contextlib
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import time

try:
    import tablet as ui
except ModuleNotFoundError as err:
    if err.name != "PIL":
        raise
    ui = None


@unittest.skipIf(ui is None, "Pillow is required for UI tests")
class InterfaceTests(unittest.TestCase):
    def setUp(self):
        try:
            ui.font(28)
        except RuntimeError as exc:
            self.skipTest(str(exc))
        self.app = ui.App(preview=True)
        self.guard = contextlib.ExitStack()
        self.addCleanup(self.guard.close)
        for obj, n in [(ui.subprocess, "run"), (ui.center.probe, "_live"), (ui.wifi, "_interface")]:
            self.guard.enter_context(patch.object(obj, n, side_effect=AssertionError("real I/O")))

    def visible(self):
        self.app.draw()
        return {key: box for box, key in self.app.hits}

    def press(self, key):
        x, y, right, bottom = self.visible()[key]
        self.app.tap((x + right) // 2, (y + bottom) // 2)

    def test_preview_no_real_actions(self):
        for i in range(5):
            self.press("page" + str(i))
            self.assertEqual(self.app.page, i)
            self.assertFalse((ui.WRITES | {"external"}) & self.visible().keys())
        self.press("scan")
        self.assertIsNone(self.app.busy)
        self.press("reboot")
        self.assertEqual(set(self.visible()), {"dismiss", "accept"})
        self.press("accept")
        self.assertIsNone(self.app.busy)
        for key in ui.WRITES | {"reboot", "probe", "join", "offline", "check"}:
            with self.assertRaises(ValueError):
                self.app.work(key)

    def test_credential_dialog_and_pagination(self):
        a = self.app
        a.page = 4
        a.networks = [dict(ssid=str(i), signal=-51, security=ui.wifi.WPA2) for i in range(4)]
        a.networks[0]["security"] = "Open"
        self.assertNotIn("net0", self.visible())
        self.press("next")
        self.press("net3")
        self.assertNotIn("join", self.visible())
        self.assertNotIn("reboot", self.visible())
        self.press("typea")
        self.press("shift")
        for c in "B#C !DE":
            self.press("type" + c)
        self.assertEqual(a.secret, "aB#C !DE")
        self.press("delete")
        self.assertNotIn("join", self.visible())
        self.press("typeZ")
        self.press("join")
        self.assertEqual((a.secret, a.ssid), ("", ""))
        self.press("net3")
        self.press("typea")
        self.press("dismiss")
        self.assertEqual((a.secret, a.ssid), ("", ""))

    def test_read_only_second_gate(self):
        a = self.app
        a.preview = False
        a.store = Mock()
        a.snapshot = ("dir", "sha", "8:1")
        a.package = {"version": 37}
        a.model.update(ready=True, trial=True, consumed=True)
        for page in (1, 2, 3):
            a.page = page
            self.assertFalse((ui.WRITES | {"external"}) & self.visible().keys())
        for key in ui.WRITES | {"external"}:
            with self.assertRaises(ValueError):
                a.work(key)
        self.assertFalse(a.store.mock_calls)

    def test_operator_requires_confirmation(self):
        a = self.app
        a.preview = False
        a.operator = True
        a.store = Mock()
        a.package = {"version": 37, "directory": "fake"}
        a.model.update(ready=True, trial=False, alternate=32)
        a.page = 2
        self.press("stage")
        self.assertFalse(a.store.mock_calls)
        self.assertEqual(set(self.visible()), {"dismiss", "accept"})
        self.press("dismiss")
        self.assertFalse(a.store.mock_calls)
        self.press("stage")
        a.store.stage.return_value = dict(a.model, trial=True, alternate=37)
        self.press("accept")
        self.assertFalse(self.visible())
        for _ in range(200):
            a.receive()
            if a.busy is None:
                break
            time.sleep(0.01)
        a.store.stage.assert_called_once_with("fake")
        self.assertTrue(a.model["trial"])
        self.assertNotIn("confirm", self.visible())
        a.model.update(consumed=True)
        self.assertIn("confirm", self.visible())
        self.assertIsNone(a.package)

    def test_no_raw_credential_error(self):
        a = self.app
        a.preview = False
        with patch.object(ui.wifi, "connect", side_effect=RuntimeError("secret placeholder")):
            a.execute("join", "Test", "secret placeholder")
            a.receive()
        self.assertTrue(a.failure)
        self.assertNotIn("secret", a.message)

    def test_usb_update_is_staged_in_ram(self):
        a = self.app
        a.preview = False
        a.store = Mock()
        a.store.inspect.return_value = dict(active=32, alternate=32)
        with (
            patch.object(ui, "OFFLINE") as direct,
            patch.object(ui, "mounted") as mount,
            patch("shutil.disk_usage") as usage,
            patch.object(ui.up, "stage") as stage,
        ):
            direct.is_dir.return_value = False
            usage.return_value.free = 250 << 20
            mount.return_value = contextlib.nullcontext((Path("/test"), "8:1"))
            stage.return_value = dict(status="staged", version=37, directory="/run/slot")
            _, out = a.work("offline")
            self.assertEqual(out["package"]["version"], 37)
            mount.assert_called_once_with()
            self.assertEqual(stage.call_args.args[0], "/run/iceland-updates")
            self.assertEqual(stage.call_args.kwargs["offline"], Path("/test/Iceland-Update"))
            a.store.stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
