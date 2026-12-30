#!/usr/bin/env python3

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("stage-video-firmware.py")


class StageVideoFirmwareTest(unittest.TestCase):
    def run_script(self, source, output, env=None):
        environment = os.environ.copy()
        if source is not None:
            environment["ICELAND_VIDEO_FW_DIR"] = str(source)
        else:
            environment.pop("ICELAND_VIDEO_FW_DIR", None)
        if env:
            environment.update(env)
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(output)],
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def test_stages_elf_and_reports_to_addon_path(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source_dir = root / "input"
            source_dir.mkdir()
            firmware = b"\x7fELF\x01\x01" + b"\0" * (128 * 1024)
            (source_dir / "vpu40_2v.mbn").write_bytes(firmware)
            output = root / "stage"

            result = self.run_script(source_dir, output)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((output / "firmware" / "vpu40_2v.mbn").read_bytes(), firmware)
            report = json.loads((output / "report.json").read_text())
            self.assertEqual(report["firmware_prefix"], "firmware")
            self.assertEqual(report["directory"], "firmware")
            self.assertEqual(report["files"][0]["bytes"], len(firmware))

    def test_rejects_wrong_binary_format(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source_dir = root / "input"
            source_dir.mkdir()
            (source_dir / "vpu40_2v.mbn").write_bytes(b"not firmware" * 10000)

            result = self.run_script(source_dir, root / "stage")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not a 32-bit little-endian ELF", result.stderr)


if __name__ == "__main__":
    unittest.main()
