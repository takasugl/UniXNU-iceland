// SPDX-License-Identifier: BSD-2-Clause-Patent
// Compiled by test_data_policy.py with a disposable header and no block devices.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <type_traits>
#include <vector>
#include "IcelandDataPolicy.h"
#include "fixture.h"

using namespace iceland_data;
constexpr uint64_t pages = (283ULL << 30) / persist::kBlock;
constexpr uint64_t bytes = pages * persist::kBlock;

static Window opened()
{
    Window window = {};
    assert(window.open(persist::windowBlocks(pages), bytes, fixtureSeed, kFloor, kTotal));
    return window;
}

// Exercise the actual RamBlock reader. The only simulated storage is the
// header and bitmap. No successful write or sync is possible in this fixture.
struct Memory {
    Window &window;
    bool empty;
    unsigned writes = 0;

    bool read(uint64_t block, uint32_t count, void *dst)
    {
        if (!window.permits(block, count, false) || count != 1 ||
            block > persist::bitmapBlocks(pages)) return false;
        if (!block) {
            memcpy(dst, fixtureHeader, persist::kBlock);
            return window.validHeader(dst);
        }
        memset(dst, 0, persist::kBlock);
        if (!empty && block == persist::bitmapBlocks(pages))
            static_cast<uint8_t *>(dst)[persist::kBlock - 1] = 0x80;
        return true;
    }

    bool write(uint64_t, uint32_t, const void *) { ++writes; return false; }
    bool sync() { ++writes; return false; }
};

static void check_layout()
{
    static_assert(std::is_trivial<Window>::value && std::is_standard_layout<Window>::value,
                  "the kernel window must not require an initializer");
    static_assert(kFirst == 45801216 && kLast == 124444415 && kFloor == 4264192, "geometry");
    assert(rootMatches(kFirst, kLast, kFloor * persist::kBlock, fixtureRoot));
    assert(!rootMatches(kFirst + 1, kLast, kFloor * persist::kBlock, fixtureRoot));
    assert(!rootMatches(kFirst, kLast - 1, kFloor * persist::kBlock, fixtureRoot));
    assert(!rootMatches(kFirst, kLast, kFloor * persist::kBlock + 1, fixtureRoot));
    assert(!rootMatches(kFirst, kLast, kFloor * persist::kBlock, nullptr));
    assert(!rootMatches(kFirst, kLast, kFloor * persist::kBlock, otherSeed));
    assert(identity(pages) && !memcmp(identity(pages), fixtureSeed, 32));
    assert(!identity(0) && !identity(pages + 1) && !identity(128ULL << 18));

    const uint64_t n = persist::windowBlocks(pages);
    Window w = {};
    assert(!w.ready && !w.extraStart() && !w.validHeader(fixtureHeader));
    assert(!w.open(n, bytes, nullptr, kFloor, kTotal));
    assert(!w.open(n, bytes, otherSeed, kFloor, kTotal));
    assert(!w.open(n, bytes + 1, fixtureSeed, kFloor, kTotal));
    assert(!w.open(n, bytes - 4096, fixtureSeed, kFloor, kTotal));
    assert(!w.open(persist::windowBlocks(128ULL << 18), 128ULL << 30, fixtureSeed, kFloor, kTotal));
    assert(!w.open(n - 1, bytes, fixtureSeed, kFloor, kTotal));
    assert(!w.open(n, bytes, fixtureSeed, kFloor - 1, kTotal));
    assert(!w.open(n, bytes, fixtureSeed, kFloor, kTotal + 1));
    assert(w.open(n, bytes, fixtureSeed, kFloor, kTotal));
    assert(!w.open(n, bytes, fixtureSeed, kFloor, kTotal));
    assert(!w.extraStart() && !w.ready);
    assert(kFloor + w.blocks <= kTotal - (512ULL << 20) / persist::kBlock);
}

static void check_header()
{
    auto window = opened();
    uint8_t header[persist::kBlock];
    assert(!window.validHeader(nullptr));
    assert(window.validHeader(fixtureHeader));
    for (const unsigned index : {0u, 8u, 24u, 56u, 60u, 64u, 4095u}) {
        memcpy(header, fixtureHeader, sizeof(header));
        header[index] ^= 1;
        assert(!window.validHeader(header));
    }
    persist::encodeHeader(header, pages, otherSeed, 2);
    assert(!window.validHeader(header));
    persist::encodeHeader(header, pages - 1, fixtureSeed, 2);
    assert(!window.validHeader(header));
    for (unsigned gen : {0u, 1u, 2u, 3u, UINT32_MAX}) {
        persist::encodeHeader(header, pages, fixtureSeed, gen);
        assert(window.validHeader(header) == (gen >= 2));
    }
}

static void check_resume()
{
    std::vector<uint8_t> bits(persist::bitmapBlocks(pages) * persist::kBlock);
    auto w = opened();
    Memory io{w, true};
    persist::Overlay data;
    assert(data.open(io, pages, fixtureSeed, false, bits.data()) == persist::Open::Resumed);
    assert(!data.present && !w.resume(data, true, 2, 1, 1));
    assert(!w.ready && !w.extraStart() && !io.writes);
    io.empty = false;
    assert(data.open(io, pages, fixtureSeed, false, bits.data()) == persist::Open::Resumed);
    assert(data.present == 1 && data.generation == 2 && data.has(pages - 1));
    assert(!w.resume(data, false, 2, 1, 1));
    assert(!w.resume(data, true, 1, 1, 1));
    assert(!w.resume(data, true, 2, 0, 1));
    assert(!w.resume(data, true, 2, 1, 0));
    const auto reject = [&](const persist::Overlay &copy) {
        assert(!w.resume(copy, true, 2, 1, 1));
        assert(!w.ready && !w.extraStart() && !w.permits(1, 1, true));
    };
    auto bad = data;
    bad.active = false; reject(bad);
    bad = data; bad.readOnly = true; reject(bad);
    bad = data; bad.header = 3; reject(bad);
    bad = data; bad.pages--; reject(bad);
    bad = data; bad.present = pages + 1; reject(bad);
    bad = data; bad.bitmap = nullptr; reject(bad);
    bad = data; bad.generation = 0; reject(bad);
    bad = data; bad.generation = 1; reject(bad);
    assert(w.permits(0, 1, false) && !w.permits(0, 2, false));
    assert(!w.permits(w.blocks - 1, 1, true));
    assert(w.resume(data, true, 2, 1, 1));
    assert(w.ready && !w.extraStart() && !io.writes);
    assert(!w.resume(data, true, 2, 1, 1));
    assert(!w.permits(0, 1, true));
    const auto last = persist::bitmapBlocks(pages);
    assert(w.permits(1, 1, true) && !w.permits(1, 2, true));
    assert(w.permits(last, 1, true) && !w.permits(last, 2, true));
    assert(w.permits(last + 1, 2, true) && w.permits(w.blocks - 1, 1, true));
    for (bool write : {true, false}) {
        assert(!w.permits(1, 0, write));
        assert(!w.permits(w.blocks, 1, write));
        assert(!w.permits(w.blocks - 1, 2, write));
        assert(!w.permits(UINT64_MAX, UINT32_MAX, write));
    }
}

int main()
{
    check_layout();
    check_header();
    check_resume();
    puts("PASS strict 283 GiB resume with actual PersistOverlay and synthetic metadata");
}
