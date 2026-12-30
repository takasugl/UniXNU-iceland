# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host checks for clearing the write-combining sensor DMA window."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent


class SensorDmaTests(unittest.TestCase):
    def test_volatile_zero(self):
        program = r'''
#include "IcelandSensorDma.h"
#include <cstdint>
#include <cstring>

int main() {
    alignas(64) uint8_t storage[1152];
    const unsigned offsets[] = {0, 1, 3, 7, 8, 63};
    for (unsigned off : offsets) {
        std::memset(storage, 0xa5, sizeof(storage));
        uint8_t *p = storage + 16 + off;
        IcelandSensorDma::iceland_sensor_dma_zero(p, 1024);
        for (unsigned i = 0; i < 16 + off; ++i)
            if (storage[i] != 0xa5) return 1;
        for (unsigned i = 0; i < 1024; ++i)
            if (p[i] != 0) return 2;
        for (unsigned i = 16 + off + 1024; i < sizeof(storage); ++i)
            if (storage[i] != 0xa5) return 3;
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "dma.cpp"
            exe = Path(tmp) / "dma"
            source.write_text(program)
            subprocess.run([os.environ.get("CXX", "clang++"), "-std=c++17",
                            "-Wall", "-Wextra", "-Werror", "-O2",
                            "-I", PACKAGE, source,
                            PACKAGE / "IcelandSensorDma.cpp", "-o", exe], check=True)
            subprocess.run([exe], check=True)

    def test_session_uses_device_writes(self):
        source = (PACKAGE / "IcelandSsc.cpp").read_text()
        self.assertRegex(source, re.compile(
            r"\biceland_sensor_dma_zero\s*\(\s*dma\s*,\s*size\s*\)"))
        self.assertNotRegex(source, re.compile(r"\bmemset\s*\(\s*dma\s*,"))


if __name__ == "__main__":
    unittest.main()
