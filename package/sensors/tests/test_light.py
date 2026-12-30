# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the ALS client against the UniXNU-sheng QRTR and QSH sources."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.environ.get("ICELAND_SHENG_PACKAGE"), "set ICELAND_SHENG_PACKAGE to sheng/package")
class LightProtocolTests(unittest.TestCase):
    def test_qrtr_sensor_hid(self):
        sheng = Path(os.environ["ICELAND_SHENG_PACKAGE"]).resolve(strict=True)
        source = Path(__file__).with_suffix(".cpp")
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "qrtr.o"
            exe = Path(tmp) / "light"
            for variant, extra in [
                ("optimized", ["-O2"]),
                ("sanitized", ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]),
            ]:
                with self.subTest(variant=variant):
                    flags = ["-Wall", "-Wextra", "-Werror", "-I", sheng, *extra]
                    subprocess.run([os.environ.get("CC", "clang"), "-std=c11", *flags,
                                    "-c", sheng / "QcomQrtr.c", "-o", obj], check=True)
                    subprocess.run([os.environ.get("CXX", "clang++"), "-std=c++17", *flags,
                                    source, obj, "-o", exe], check=True)
                    subprocess.run([exe], check=True, timeout=30)


if __name__ == "__main__":
    unittest.main()
