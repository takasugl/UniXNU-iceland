# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the board sensor session with synthetic register and DMA buffers."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("build_sensors", HERE.parent / "build_sensors.py")
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


@unittest.skipUnless(os.environ.get("ICELAND_SHENG_PACKAGE"), "set ICELAND_SHENG_PACKAGE to sheng/package")
class SensorSession(unittest.TestCase):
    def test_session(self):
        sheng = Path(os.environ["ICELAND_SHENG_PACKAGE"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            BUILD.prepare_rpc(sheng, work)
            exe = work / "session"
            for variant, extra in [
                ("optimized", ["-O2"]),
                ("sanitized", ["-O1", "-g", "-fsanitize=address,undefined",
                               "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]),
            ]:
                with self.subTest(variant=variant):
                    subprocess.run([os.environ.get("CXX", "clang++"), "-std=c++17",
                                    "-Wall", "-Wextra", "-Werror", *extra, "-I", work,
                                    "-I", HERE.parent, HERE / "test_session.cpp",
                                    HERE.parent / "IcelandSensorDma.cpp", "-o", exe],
                                   check=True)
                    subprocess.run([exe], check=True, timeout=30)


if __name__ == "__main__":
    unittest.main()
