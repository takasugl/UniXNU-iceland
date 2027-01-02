# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run inside a v0.5 tree after git apply wifi-dma.patch. No device needed."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


PREAMBLE = r"""
#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>
using IOLock = int;
struct Region { uintptr_t va = 0; };
using vm_offset_t = uint64_t;
using vm_size_t = size_t;
static int lock;
static IOLock *IOLockAlloc() { return &lock; }
static void IOLockLock(IOLock *) {}
static void IOLockUnlock(IOLock *) {}
static void iceland_power_log(const char *, ...) {}
constexpr size_t chunk = 4u << 20;
static unsigned maps, fail_at = 32;
static std::vector<unsigned char> storage(32 * (chunk + 4096), 0xa5);
static vm_offset_t ml_io_map_wcomb(vm_offset_t pa, vm_size_t n) {
    assert(n == chunk);
    assert(maps < 32 && pa == 0xb0000000ULL + chunk * maps);
    if (maps == fail_at) return 0;
    return reinterpret_cast<vm_offset_t>(storage.data() + (chunk + 4096) * maps++);
}
"""

CHECK = r"""
} // namespace
int main() {
    fail_at = 18;
    assert(!wifiArenaInit() && maps == 18);
    fail_at = 32;
    maps = 0;
    assert(wifiArenaInit() && maps == 32);
    assert(!wifiArenaAlloc(0, nullptr) && !wifiArenaAlloc(chunk+1, nullptr));
    assert(!wifiArenaAlloc(SIZE_MAX, nullptr));
    uint64_t bus = 0;
    auto *first = static_cast<uint8_t *>(wifiArenaAlloc(1, &bus));
    assert(first && bus == 0xb0001000ULL && wifiArenaMap(first, 1, 0) == bus);
    assert(!wifiArenaMap(first, chunk, 0));
    int outside;
    assert(!wifiArenaMap(&outside, 1, 0));
    wifiArenaFree(first);
    for (int pass = 0; pass != 2; ++pass) {
        std::vector<void *> live;
        for (unsigned i = 1; i < 32; ++i) {
            auto *p = static_cast<uint8_t *>(wifiArenaAlloc(chunk, &bus));
            assert(p && bus == 0xb0000000ULL + i * chunk);
            assert(wifiArenaMap(p + 17, chunk - 17, 0) == bus + 17);
            assert(!wifiArenaMap(p + 17, chunk - 16, 0));
            live.push_back(p);
        }
        assert(!wifiArenaAlloc(chunk, &bus));
        if (pass) {
            for (auto it = live.rbegin(); it != live.rend(); ++it) wifiArenaFree(*it);
        } else {
            for (auto *p : live) wifiArenaFree(p);
        }
        assert(gArena.count == 32 && gArena.used == 4096);
        for (unsigned i = 0; i < 32; ++i)
            assert(storage[(i+1) * (chunk+4096) - 4096] == 0xa5);
    }
}
"""


class WifiDma(unittest.TestCase):
    def test_noncontiguous_cpu_windows(self):
        path = Path("external/drivers/IcelandWifi/IcelandWifiDma.inc")
        code = path.read_text().split("void wifiArenaSync(", 1)[0]
        # Host test has no DMA device. Only omit ARM cache maintenance.
        code = re.sub(r'__asm__ volatile\([^;]+\);', '(void)0;', code)
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'test'
            subprocess.run(['c++', '-std=c++17', '-O2', '-x', 'c++', '-',
                            '-o', str(exe)], input=PREAMBLE + code + CHECK,
                           text=True, check=True)
            subprocess.run([exe], check=True)


if __name__ == '__main__':
    unittest.main()
