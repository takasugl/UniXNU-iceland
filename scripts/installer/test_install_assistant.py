# SPDX-License-Identifier: BSD-2-Clause-Patent
"""A simulated Mac terminal. Never invoke sudo, fastboot or diskutil."""

from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from linux import install


class Assistant(unittest.TestCase):
    def setUp(self):
        ctx = ExitStack()
        self.addCleanup(ctx.close)
        self.args = SimpleNamespace(
            folder=Path("/mock/setup"), usb=Path("/Volumes/USB"), sha256="9" * 64,
            images=Path("/mock/local"), ipsw=None,
        )
        self.get = ctx.enter_context(
            patch.object(
                install,
                "inventory",
                return_value=(Path("/mock/pinned"), dict(manifest_sha256=self.args.sha256)),
            )
        )
        self.prepare = ctx.enter_context(patch.object(install.subprocess, "run"))
        self.start = ctx.enter_context(patch.object(install.start, "main"))
        self.usb = ctx.enter_context(patch.object(install, "usb_volume"))
        self.usb.return_value = "5" * 64
        self.reply = ctx.enter_context(patch("builtins.input"))
        ctx.enter_context(patch("builtins.print"))
        ctx.enter_context(patch.object(install.sys, "platform", "darwin"))
        ctx.enter_context(patch.object(install.sys.stdin, "isatty", return_value=True))
        ctx.enter_context(patch.object(install.os, "geteuid", return_value=501))
        ctx.enter_context(patch.object(install.shutil, "which", return_value="mock"))

    def test_check_is_offline_and_never_privileged(self):
        self.args.usb = None
        install.wizard(self.args)
        self.usb.assert_not_called()
        self.start.assert_not_called()
        self.prepare.assert_not_called()
        self.reply.assert_not_called()

    def test_drag_drop_and_blank_default_stop_after_check(self):
        self.reply.side_effect = [r"/Volumes/My\ Drive/Setup", self.args.sha256, ""]
        install.guided()
        self.assertEqual(self.get.call_args.args[:2], (Path("/Volumes/My Drive/Setup"), self.args.sha256))
        self.usb.assert_not_called()
        self.prepare.assert_not_called()
        self.start.assert_not_called()

    def test_guided_route_uses_explicit_source_and_handoff(self):
        self.reply.side_effect = ["/tmp/kit", self.args.sha256, "1", "/Volumes/One", "1", "/tmp/os", "", "stop"]
        install.guided()
        cmd = self.prepare.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--images") + 1], Path("/tmp/os"))
        self.assertEqual(cmd[cmd.index("--target") + 1], Path("/Volumes/One"))
        self.start.assert_not_called()

    def test_never_evaluate_dropped_paths_or_continue_on_failed_preflight(self):
        for bad in ("", "relative", "/tmp/kit /etc", "$(echo anything)", "/tmp/a\n/tmp/b"):
            with self.assertRaises(ValueError):
                install.drop(bad)
        self.get.side_effect = ValueError("missing board")
        self.reply.side_effect = ["/tmp/kit", self.args.sha256]
        with self.assertRaisesRegex(ValueError, "missing board"):
            install.guided()
        self.assertEqual(self.reply.call_count, 2)
        self.prepare.assert_not_called()
        self.start.assert_not_called()

    def test_incomplete_kit_cannot_prompt(self):
        self.get.side_effect = ValueError("missing")
        with self.assertRaises(ValueError):
            install.wizard(self.args)
        self.reply.assert_not_called()
        self.prepare.assert_not_called()
        self.start.assert_not_called()

    def test_cancel_before_preparation(self):
        self.reply.return_value = "cancel"
        install.wizard(self.args)
        self.prepare.assert_not_called()
        self.start.assert_not_called()

    def test_preparation_does_not_imply_boot(self):
        self.reply.side_effect = ["", ""]
        install.wizard(self.args)
        self.prepare.assert_called_once()
        command = self.prepare.call_args.args[0]
        self.assertIn("--images", command)
        self.assertEqual(command[command.index("--usb-id") + 1], self.usb.return_value)
        self.assertNotIn("--apple", command)
        self.start.assert_not_called()

    def test_ipsw_is_forwarded_and_cancelled_before_boot(self):
        self.args.images = None
        self.args.ipsw = Path("/mock/local.ipsw")
        self.reply.side_effect = ["", "cancel"]
        install.wizard(self.args)
        command = self.prepare.call_args.args[0]
        self.assertEqual(command[command.index("--ipsw") + 1], self.args.ipsw)
        self.assertNotIn("--apple", command)
        self.start.assert_not_called()

    def test_missing_fastboot_does_not_prompt(self):
        with patch.object(install.shutil, "which", return_value=None), self.assertRaises(ValueError):
            install.wizard(self.args)
        self.reply.assert_not_called()
        self.prepare.assert_not_called()

    def test_explicit_handoff_only(self):
        self.args.images = None
        self.reply.side_effect = ["", "GO"]
        install.wizard(self.args)
        self.assertIn("--apple", self.prepare.call_args.args[0])
        self.start.assert_called_once_with(
            ["/mock/setup/ram", "--manifest-sha256", self.args.sha256, "--boot", "--first-install"]
        )
