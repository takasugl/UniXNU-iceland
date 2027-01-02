# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the v0.5 CPU page check with synthetic EL1 register fields."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


DRIVERS = Path('external/drivers')
BOARD = DRIVERS / 'Adreno840'
SHARED = DRIVERS / 'Adreno740'
PROGRAM = r"""
#include <cassert>
#include "IcelandGpuGeometry.h"

int main() {
    constexpr uint64_t four = UINT64_C(2) << 30;
    constexpr uint64_t sixteen = (UINT64_C(1) << 30) | (2u << 14);
    NativeAdrenoCpuState state{four, 0, 0x101001, 1, 16384, 16384};
    assert(!NativeAdrenoCpuGeometryMatches(state, 16384));
    assert(IcelandGpuGeometryMatches(state, 16384) == bool(ICELAND_VM16K));
    for (unsigned lower = 0; lower < 4; ++lower) {
        for (unsigned upper = 0; upper < 4; ++upper) {
            state.tcr = (uint64_t(upper) << 30) | (lower << 14);
            const bool correct = ICELAND_VM16K && lower == 0 && upper == 2;
            assert(IcelandGpuGeometryMatches(state, 16384) == correct);
        }
    }
    state.tcr = four;
    for (uint64_t invalid : {0ULL, 1ULL, 0x100002ULL, 0x100800ULL}) {
        state.ttbr1 = invalid;
        assert(!IcelandGpuGeometryMatches(state, 16384));
    }
    state.ttbr1 = 0x100000;
    state.sctlr = 0;
    assert(!IcelandGpuGeometryMatches(state, 16384));
    state.sctlr = 1;
    state.kernel_map_page_bytes = 4096;
    assert(!IcelandGpuGeometryMatches(state, 16384));
    state.kernel_page_bytes = 4096;
    assert(IcelandGpuGeometryMatches(state, 4096) == !ICELAND_VM16K);
    state.kernel_page_bytes = state.kernel_map_page_bytes = 16384;
    state.tcr = sixteen;
    assert(IcelandGpuGeometryMatches(state, 16384) == !ICELAND_VM16K);
}
"""


class GeometryTest(unittest.TestCase):
    def test_cpu_source(self):
        stage = runpy.run_path(str(BOARD / 'build.py'))['stage_cpu']
        source = SHARED / 'NativeAdrenoCpu.cpp'
        original = source.read_bytes()
        with tempfile.TemporaryDirectory() as temp:
            target = stage(source, Path(temp))
            self.assertIn('IcelandGpuGeometryMatches(*out,PAGE_SIZE)', target.read_text())
            self.assertEqual(source.read_bytes(), original)
            with self.assertRaises(ValueError):
                stage(target, Path(temp) / 'repeat')

    def test_geometry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'IOKit').mkdir()
            (root / 'IOKit/IOTypes.h').write_text(
                'using IOReturn = int; constexpr IOReturn kIOReturnSuccess = 0;\n')
            main = root / 'main.cpp'
            main.write_text('#include <initializer_list>\n' + PROGRAM)
            for vm16k in (0, 1):
                with self.subTest(vm16k=vm16k):
                    executable = root / 'check'
                    subprocess.run(['c++', '-std=c++17', '-Wall', '-Werror',
                                    f'-DICELAND_VM16K={vm16k}', '-DARM_PGSHIFT=12',
                                    '-I', root, '-I', BOARD, '-I', SHARED,
                                    main, '-o', executable], check=True)
                    subprocess.run([executable], check=True)


if __name__ == '__main__':
    unittest.main()
