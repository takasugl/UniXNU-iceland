// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only test: two files created by test_volume_map.py in a clean directory.
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#endif
#include "IcelandVolumeMap.h"

using iceland_volume::VolumeInfo;
using iceland_volume::VolumeMap;
using iceland_volume::Range;
constexpr uint64_t start = 262400, end = 78380800;
using Bits = std::array<uint8_t,4096>;
constexpr uint64_t width = 32768, pages = 2392;

struct Pin {
    uint8_t expected[48] = {};
    unsigned calls = 0;
    static bool verify(void *ctx, const uint8_t *data, size_t size) {
        auto *pin = static_cast<Pin *>(ctx);
        assert(pin && size <= UINT32_MAX);
        ++pin->calls;
        uint8_t actual[48];
#if defined(__APPLE__)
        assert(CC_SHA384(data, static_cast<CC_LONG>(size), actual));
#else
        assert(SHA384(data, size, actual));
#endif
        return !memcmp(pin->expected, actual, 48);
    }
};

static void closed(const VolumeMap &map) {
    VolumeInfo v = {};
    Range span = {};
    assert(!map.valid() && !map.permitsWrite(start+70, 1));
    assert(!map.volume(0, v) && !map.range(2, 0, span));
    Bits before = {}, after = {};
    assert(!map.permitsBitmapChange(1, before.data(), after.data(), before.size()));
}

static void set(Bits &bits, uint64_t page) {
    bits[(page%width)/8] |= 1u << (page%8);
}

static void bitmap(const VolumeMap &map) {
    Bits before = {}, after = {};
    auto allow = [&](uint64_t index) {
        return map.permitsBitmapChange(index, before.data(), after.data(), before.size());
    };
    assert(allow(8) && !allow(pages) && !allow(UINT64_MAX));
    for (size_t length : {size_t(0), size_t(4095), size_t(4097), size_t(8192), SIZE_MAX})
        assert(!map.permitsBitmapChange(8, before.data(), after.data(), length));
    assert(!map.permitsBitmapChange(8, nullptr, after.data(), 4096));
    assert(!map.permitsBitmapChange(8, before.data(), nullptr, 4096));
    assert(!map.permitsBitmapChange(8, before.data(), before.data(), 4096));
    std::array<uint8_t,4097> overlap = {};
    assert(!map.permitsBitmapChange(8, overlap.data(), overlap.data()+1, 4096));
    // This map has a protected run straddling bitmap pages 8 and 9 and
    // another spanning all of bitmap page 11. Use a single-page oracle.
    for (uint64_t index : {0, 7, 8, 9, 10, 11, 12, 2391}) {
        before.fill(0);
        after.fill(0);
        const uint64_t base = index*width;
        for (uint64_t i = 0; i < width; ++i) {
            const uint64_t page = base+i;
            bool guarded = page < 256 || page >= end-1 ||
                           (page >= start+1 && page <= start+5) ||
                           (page >= start+8 && page <= start+14) ||
                           (page >= 9*width-2 && page < 9*width+4) ||
                           (page >= 11*width-7 && page < 12*width+11);
            if (!guarded) set(after, page);
        }
        assert(allow(index));
        for (uint64_t i = 0; i < 16; ++i) {
            for (uint64_t bit : {i, width-1-i, 256+i}) {
                auto &byte = after[bit/8];
                const uint8_t mask = 1u << (bit%8);
                if (byte & mask) continue;
                byte |= mask;
                assert(!allow(index));
                byte ^= mask;
            }
        }
    }
    before.fill(0);
    after.fill(0);
    // Unchanged protected bits beside newly allocated unprotected pages
    // in the same byte are allowed. A single newly revealed hole is not.
    set(before, start+1);
    set(before, start+3);
    after = before;
    set(after, start-1);
    set(after, start+6);
    set(after, start+15);
    assert(allow(8));
    set(after, start+5);
    assert(!allow(8));
    after = before;
    set(after, start+14);
    assert(!allow(8));
    after = before;
    before[4095] |= 0x80;
    set(after, start+6);
    assert(!allow(8));  // equal popcount does not permit clearing a bit
    after.fill(0);
    assert(!allow(8));
}

static void largeBitmap(const VolumeMap &map) {
    // Probe all 2,392 bitmap pages with two million interleaved intervals.
    // A full table walk per page would visit billions of unrelated runs.
    Bits oldBits = {}, newBits = {};
    for (uint64_t index = 0; index < pages; ++index) {
        newBits.fill(0);
        const uint64_t first = index*width+512;
        set(newBits, first);
        const bool expected = first <= start || first > start+(2u<<20);
        assert(map.permitsBitmapChange(index, oldBits.data(), newBits.data(), 4096) == expected);
    }
}

static void query(const VolumeMap &map, const uint8_t *raw) {
    VolumeInfo v = {};
    Range span = {};
    assert(!map.volume(1, v) && !map.volume(3, v) && !map.volume(UINT32_MAX, v));
    assert(!map.range(1, 0, span) && !map.range(0, 4, span) && !map.range(2, UINT64_MAX, span));
    assert(map.volume(0, v) && v.slot == 0 && v.role == 1 && v.range_count == 4);
    assert(v.superblock == start+5 && !memcmp(v.uuid, raw+40, 16));
    assert(!memcmp(v.group, raw+56, 16) && !memcmp(v.digest, raw+88, 48));
    assert(map.volume(2, v) && v.slot == 2 && v.role == 16 && v.range_count == 3);
    assert(v.superblock == start+14 && !memcmp(v.uuid, raw+208, 16));
    assert(!memcmp(v.group, raw+224, 16) && !memcmp(v.digest, raw+256, 48));
    assert(map.range(0, 3, span) && span.start == end-1 && span.count == 1);
    assert(map.range(2, 1, span) && span.start == start+8 && span.count == 7);
    assert(!map.permitsWrite(0, 1) && !map.permitsWrite(255, 2));
    assert(map.permitsWrite(256, start-256) && !map.permitsWrite(start-1, 2));
    assert(map.permitsWrite(start, 1) && !map.permitsWrite(start, 2));
    assert(map.permitsWrite(start+107, end-1-(start+107)));
    assert(!map.permitsWrite(start+107, end-(start+107)));
    assert(!map.permitsWrite(end, 1) && !map.permitsWrite(78381056, 1));
    assert(!map.permitsWrite(256, 0) && !map.permitsWrite(256, UINT64_MAX));
    assert(!map.permitsWrite(UINT64_MAX, 2) && !map.permitsWrite(0, 0));
    // Compare every interval covering the mixed System and Preboot runs
    // near the beginning of the main container to a simple per-page oracle.
    for (unsigned first = 0; first < 115; ++first) {
        bool writable = true;
        for (unsigned p = first; p < 120; ++p) {
            if ((p >= 1 && p <= 5) || (p >= 8 && p <= 14) || (p >= 99 && p <= 106)) writable = false;
            assert(map.permitsWrite(start+first, p-first+1) == writable);
        }
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    Pin pin;
    FILE *p = fopen("pin", "rb");
    assert(p && fread(pin.expected, 1, 48, p) == 48 && fgetc(p) == EOF);
    fclose(p);
    FILE *f = fopen("map", "rb");
    assert(f && !fseek(f, 0, SEEK_END));
    long length = ftell(f);
    assert(length >= 0 && length < 34000000 && !fseek(f, 0, SEEK_SET));
    size_t size = static_cast<size_t>(length);
    std::vector<uint8_t> buffer(size+1);
    uint8_t *data = buffer.data()+1; // no alignment guarantee
    assert(fread(data, 1, size, f) == size);
    fclose(f);
    VolumeMap map;
    closed(map);
    assert(!map.load(nullptr, size, Pin::verify, &pin));
    assert(!map.load(data, size, nullptr) && pin.calls == 0);
    bool loaded = map.load(data, size, Pin::verify, &pin);
    if (!strcmp(argv[1], "reject") || !strcmp(argv[1], "mismatch")) {
        if (!strcmp(argv[1], "mismatch")) assert(pin.calls == 1);
        assert(!loaded);
        closed(map);
        return 0;
    }
    assert(loaded && map.valid() && pin.calls == 1);
    if (!strcmp(argv[1], "query")) {
        query(map, data);
    } else if (!strcmp(argv[1], "bitmap")) {
        bitmap(map);
    } else {
        assert(!strcmp(argv[1], "maximum"));
        Range r;
        assert(map.range(2, (1u<<20)-1, r) && r.start == start+(2u<<20) && r.count == 1);
        assert(!map.permitsWrite(r.start, 1) && map.permitsWrite(r.start+1, 1));
        largeBitmap(map);
    }
    // Failed reload must revoke the previous view immediately.
    pin.expected[0] ^= 1;
    assert(!map.load(data, size, Pin::verify, &pin) && pin.calls == 2);
    closed(map);
}
