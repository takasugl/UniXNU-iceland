# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only checks of the generated sensor PD wire and listener headers."""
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
class FastRpcTests(unittest.TestCase):
    def setUp(self):
        self.sheng = Path(os.environ["ICELAND_SHENG_PACKAGE"]).resolve(strict=True)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_only_pinned_sources(self):
        for header in ("QcomFastrpcProto.h", "QcomFastrpcListener.h"):
            with self.subTest(header=header):
                inputs = self.work / header.split(".")[0]
                inputs.mkdir()
                for name in ("QcomFastrpcProto.h", "QcomFastrpcListener.h"):
                    data = (self.sheng / name).read_bytes()
                    (inputs / name).write_bytes(data + (b"\n" if name == header else b""))
                with self.assertRaisesRegex(ValueError, "Unreviewed"):
                    BUILD.prepare_rpc(inputs, self.work)

    def test_listener(self):
        BUILD.prepare_rpc(self.sheng, self.work)
        exe = self.work / "test_rpc"
        compiler = os.environ.get("CXX", "clang++")
        flags = ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", self.work, "-I", HERE.parent]
        for variant, extra in [
            ("optimized", ["-O2"]),
            ("sanitized", ["-O1", "-g", "-fsanitize=address,undefined",
                           "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]),
        ]:
            with self.subTest(variant=variant):
                subprocess.run([compiler, *flags, *extra, HERE / "test_rpc.cpp", "-o", exe], check=True)
                subprocess.run([exe], check=True, timeout=30)


if __name__ == "__main__":
    unittest.main()
