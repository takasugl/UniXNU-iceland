// SPDX-License-Identifier: BSD-2-Clause-Patent
// Only a synthetic page map, never a device or an installed filesystem.
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <type_traits>
#include <vector>
#include "DirectDisk.h"
#include "IcelandSystemDisk.h"

using namespace iceland_system;
using Page = std::array<uint8_t, 4096>;

struct Memory {
    Window policy = {};
    std::map<uint64_t, Page> blocks;
    std::vector<uint64_t> writes;
    uint64_t fault = ~0ULL;

    bool read(uint64_t block, uint32_t count, void *dst) {
        if (!policy.permits(block, count, false) || block == fault) return false;
        for (uint32_t i = 0; i < count; ++i) {
            auto *p = static_cast<uint8_t *>(dst) + i * 4096;
            auto it = blocks.find(block + i);
            if (it == blocks.end()) {
                if (block + i >= kPayload) return false; // no reads of stale pages
                memset(p, 0, 4096);
            } else memcpy(p, it->second.data(), 4096);
        }
        return block || policy.header(dst);
    }
    bool write(uint64_t block, uint32_t count, const void *src) {
        if (!policy.permits(block, count, true) || block == fault) return false;
        writes.push_back(block);
        for (uint32_t i = 0; i < count; ++i)
            memcpy(blocks[block+i].data(), static_cast<const uint8_t *>(src)+4096*i, 4096);
        return true;
    }
    bool sync() { return policy.ready; }
};

struct Buffer {
    uint8_t bytes[1024] = {};
    uint64_t read(uint64_t at, void *p, uint64_t n) { memcpy(p, bytes+at, n); return n; }
    uint64_t copy(uint64_t at, const void *p, uint64_t n) { memcpy(bytes+at, p, n); return n; }
};

// Restart from only the page map. No cached count, overlay, ready state or
// in-memory copy of a bitmap block is carried over to the next mount.
struct ColdBoot {
    std::vector<uint8_t> bits = std::vector<uint8_t>((kPayload-1)*4096);
    persist::Overlay overlay;

    bool reopen(Memory &m) {
        m.policy = {};
        overlay = {};
        memset(bits.data(), 0x5a, bits.size());
        Page scratch;
        size_t writes = m.writes.size();
        bool ok = m.policy.open(kFirst, kLast, kBlocks, kPages*4096, kIdentity) &&
                  overlay.open(m, kPages, kIdentity, false, bits.data(), false) == persist::Open::Resumed &&
                  m.policy.resume(overlay, true, 2, 1, 1, m, scratch.data());
        assert(m.writes.size() == writes && m.policy.ready == ok);
        if (!ok) assert(!m.policy.permits(1, 1, true) && !m.policy.permits(kPayload+kMain, 1, true));
        return ok;
    }
};

static void expectRead(Memory &m, persist::Overlay &ov, uint64_t offset, uint8_t value) {
    SeedDisk seed;
    seed.bytes = kPages*4096;
    Page stage;
    Buffer buf;
    memset(buf.bytes, ~value, sizeof(buf.bytes));
    bool failed = true;
    assert(directDiskIO(seed, ov, m, stage.data(), 1, false, offset, sizeof(buf.bytes), buf, &failed)
           == sizeof(buf.bytes) && !failed);
    for (uint8_t b : buf.bytes) assert(b == value);
}

static void runtime(Memory m) {
    ColdBoot boot;
    const auto header = m.blocks.at(0);
    assert(boot.reopen(m) && boot.overlay.present == 5);
    auto &ov = boot.overlay;
    Page data = {};
    // An explicit zero page counts, an overwrite of an existing page does not.
    assert(ov.writePage(m, kMain+3, data.data()) && ov.present == 6);
    data.fill(0x28);
    assert(ov.writePage(m, kEnd-1, data.data()) && ov.present == 7);
    data.fill(0xc4);
    assert(ov.writePage(m, kEnd-1, data.data()) && ov.present == 7);
    assert(boot.reopen(m) && m.policy.installed == 5 && ov.present == 7);
    assert(ov.has(kMain+3) && ov.has(kEnd-1) && m.blocks.at(0) == header);
    expectRead(m, ov, (kMain+3)*4096, 0);
    expectRead(m, ov, kEnd*4096-1024, 0xc4);
    // Sparse installation may leave stale bytes on the medium. With no
    // corresponding set bit those bytes are logically zero.
    m.blocks[kPayload+kEnd].fill(0x89);
    assert(boot.reopen(m));
    expectRead(m, ov, kEnd*4096, 0);
    // Whole commands straddling either protected margin must fail before
    // writing even the in-range part, including the last bitmap block.
    auto before = m.blocks;
    std::array<uint8_t,8192> two = {};
    assert(!ov.writeRun(m, kIsc-1, 2, two.data()));
    assert(!ov.writeRun(m, kEnd-1, 2, two.data()));
    assert(m.blocks == before && boot.reopen(m) && ov.present == 7);
    for (uint64_t block : {uint64_t(0), uint64_t(1), kPayload-1, kPayload+kMain}) {
        m.fault = block;
        assert(!boot.reopen(m) && m.blocks == before);
    }
    m.fault = ~0ULL;
    // A high total count cannot make up for a missing required page.
    m.blocks[1][0] ^= 1;
    assert(!boot.reopen(m));
    m.blocks = before;
    // An installed image has no set bits in either guard region except
    // the three pinned GPT pages. Neither region is writable at runtime.
    for (uint64_t page : {uint64_t(1), kIsc-1, kEnd, kPages-2}) {
        m.blocks[1+(page>>15)][(page>>3)&4095] |= 1 << (page & 7);
        m.blocks[kPayload+page] = {};
        assert(!boot.reopen(m));
        m.blocks = before;
    }
    for (uint64_t count : {uint64_t(1), uint64_t(8), kPages}) {
        auto *h = m.blocks[0].data();
        persist::put64(h+80, count);
        persist::put32(h+124, extensionCrc(h));
        assert(!boot.reopen(m));
        m.blocks = before;
    }
    assert(boot.reopen(m) && ov.present == 7);
}

// A fake volatile device cache. A power cut discards the cache, retaining
// only completed synchronizations. This is not an APFS transaction model.
struct Cache {
    Memory &medium;
    Memory pending;
    unsigned stop, command = 0;
    bool write(uint64_t block, uint32_t count, const void *src) {
        return ++command != stop && pending.write(block, count, src);
    }
    bool sync() {
        if (++command == stop) return false;
        medium.blocks = pending.blocks;
        return true;
    }
};

static void powerCuts(const Memory &initial) {
    // A consecutive two-page write needs two distinct bitmap blocks.
    constexpr uint64_t page = 9*32768-1;
    static_assert(page > kMain && page+1 < kEnd);
    std::array<uint8_t,8192> data;
    data.fill(0x7a);
    ColdBoot boot;
    auto &ov = boot.overlay;
    auto check = [&](Memory &m, bool first, bool second) {
        assert(m.blocks.at(0) == initial.blocks.at(0));
        assert(boot.reopen(m) && ov.present == 5u+first+second);
        assert(ov.has(page) == first && ov.has(page+1) == second);
        expectRead(m, ov, page*4096, first ? 0x7a : 0);
        expectRead(m, ov, (page+1)*4096, second ? 0x7a : 0);
    };
    // FUA: payload, bitmap 9, bitmap 10. Failure may expose a prefix of a
    // run, never an unwritten page. Discard the failed in-memory session.
    for (uint64_t fault : {kPayload+page, uint64_t(9), uint64_t(10), ~uint64_t(0)}) {
        Memory m = initial;
        assert(boot.reopen(m));
        m.fault = fault;
        assert(ov.writeRun(m, page, 2, data.data()) == (fault == ~uint64_t(0)));
        m.fault = ~0ULL;
        check(m, fault == ~uint64_t(0) || fault == 10, fault == ~uint64_t(0));
    }
    // Write back: payload, first sync, two bitmap writes, second sync.
    // Pending bitmap blocks can reach storage in either order.
    for (unsigned stop = 1; stop <= 6; ++stop) {
        Memory m = initial;
        assert(boot.reopen(m));
        std::vector<uint8_t> dirty(kPayload-1);
        ov.dirty = dirty.data();
        Cache cache{m, m, stop};
        auto ok = ov.writeRun(cache, page, 2, data.data()) && ov.flush(cache);
        assert(ok == (stop == 6) && cache.command == (ok ? 5 : stop));
        assert(m.blocks.count(kPayload+page) == (stop > 2));
        if (stop == 2) {
            Memory partial = m;
            partial.blocks[kPayload+page] = cache.pending.blocks.at(kPayload+page);
            check(partial, false, false);
        }
        unsigned masks = stop == 5 ? 4 : stop == 4 ? 2 : 1;
        for (unsigned mask = 1; mask < masks; ++mask) {
            Memory partial = m;
            if (mask & 1) partial.blocks[9] = cache.pending.blocks.at(9);
            if (mask & 2) partial.blocks[10] = cache.pending.blocks.at(10);
            check(partial, mask & 1, mask & 2);
        }
        check(m, ok, ok);
    }
}

static void load(FILE *f, void *dst, size_t n) { assert(fread(dst, 1, n, f) == n); }

int main(int argc, char **argv) {
    static_assert(std::is_trivial<Window>::value && kPages == 78381056 && kPayload == 2393);
    static_assert(kBlocks == 78383449 && kFirst == 45801216 && kLast == 124444415);
    FILE *f = fopen("input", "rb");
    assert(f);
    uint8_t packed[32];
    load(f, packed, 32);
    assert(emptySeed(packed, 32));
    assert(!emptySeed(packed, 31) && !emptySeed(packed, 33) && !emptySeed(nullptr, 32));
    for (auto &byte : packed) { byte ^= 1; assert(!emptySeed(packed, 32)); byte ^= 1; }
    SeedDisk disk;
    disk.bytes = kPages * 4096;
    uint64_t count = 1;
    assert(seedCountNonzero(packed, sizeof(packed), &count) && count == 0);
    Memory m;
    load(f, m.blocks[0].data(), 4096);
    for (uint64_t page : {uint64_t(0), kPages-5, kPages-1, kIsc, kMain}) {
        load(f, m.blocks[kPayload + page].data(), 4096);
        m.blocks[1 + (page >> 15)][(page >> 3) & 4095] |= 1 << (page & 7);
    }
    assert(fgetc(f) == EOF);
    fclose(f);
    if (argc == 2 && !strcmp(argv[1], "runtime")) { runtime(m); return 0; }
    if (argc == 2 && !strcmp(argv[1], "power")) { powerCuts(m); return 0; }
    assert(argc == 1);
    const uint8_t *hash = m.blocks[0].data() + 24;
    auto &w = m.policy;
    assert(!w.permits(0, 1, false));
    assert(!w.open(kFirst + 1, kLast, kBlocks, disk.bytes, hash));
    assert(!w.open(kFirst, kLast - 1, kBlocks, disk.bytes, hash));
    assert(!w.open(kFirst, kLast, kBlocks-1, disk.bytes, hash));
    assert(!w.open(kFirst, kLast, kBlocks, 283ULL << 30, hash));
    assert(!w.open(kFirst, kLast, kBlocks, disk.bytes, packed));
    assert(w.open(kFirst, kLast, kBlocks, disk.bytes, hash));
    assert(!w.open(kFirst, kLast, kBlocks, disk.bytes, hash));
    assert(!w.permits(1, 1, true) && !w.permits(1, 1, false) && !w.permits(0, 2, false));

    Page bad = {};
    assert(!w.header(bad.data()));
    for (auto at : {0, 7, 8, 12, 16, 24, 56, 60, 64, 72, 76, 80, 88, 124, 128, 4095}) {
        bad = m.blocks[0];
        bad[at] ^= 1;
        assert(!w.header(bad.data()));
    }
    for (auto flags : {0, 1, 3, 4, 7}) {
        bad = m.blocks[0];
        persist::put32(bad.data()+72, flags);
        persist::put32(bad.data()+124, extensionCrc(bad.data()));
        assert(!w.header(bad.data()));
    }
    std::vector<uint8_t> bits((kPayload-1)*4096);
    persist::Overlay ov;
    assert(ov.open(m, kPages, hash, false, bits.data(), false) == persist::Open::Resumed);
    assert(ov.present == 5 && m.writes.empty() && !w.ready);
    uint8_t stage[8192];
    auto resume = [&] { return w.resume(ov, true, 2, 1, 1, m, stage); };
    assert(!w.resume(ov, false, 2, 1, 1, m, stage));
    assert(!w.resume(ov, true, 3, 1, 1, m, stage));
    assert(!w.resume(ov, true, 2, 0, 1, m, stage));
    assert(!w.resume(ov, true, 2, 1, 0, m, stage));
    ov.present = 4;
    assert(!resume());
    ov.present = 5;
    for (uint64_t page : {uint64_t(0), kPages-5, kPages-1, kIsc, kMain}) {
        auto &value = bits[page/8];
        value ^= 1 << (page & 7);
        assert(!resume());
        value ^= 1 << (page & 7);
        auto &byte = m.blocks[kPayload+page][88];
        byte ^= 1;
        assert(!resume());
        byte ^= 1;
        m.fault = kPayload + page;
        assert(!resume());
        m.fault = ~0ULL;
    }
    assert(m.writes.empty() && !w.ready && resume() && w.ready);
    assert(!resume());
    assert(!w.permits(0, 1, true) && w.permits(kPayload-1, 1, true));
    assert(!w.permits(kPayload-1, 2, true) && !w.permits(kPayload, 1, true));
    assert(!w.permits(kPayload+kIsc-1, 2, true) && w.permits(kPayload+kIsc, 1, true));
    assert(w.permits(kBlocks-257, 1, true) && !w.permits(kBlocks-257, 2, true));
    assert(w.permits(kBlocks-1, 1, false) && !w.permits(kBlocks-1, 2, false));
    for (uint64_t at : {kBlocks, kLast-kFirst, UINT64_MAX})
        for (bool write : {false, true}) assert(!w.permits(at, 1, write));
    assert(!w.permits(kPayload+kMain, 0, false) && !w.permits(kPayload+kMain, UINT32_MAX, true));

    Buffer buf;
    bool fail = false;
    // Two adjacent 512-byte sectors straddling a 4 KiB boundary. The missing
    // second page is read as zeros despite any stale physical contents.
    const uint64_t off = (kMain+2) * 4096 - 512;
    auto transfer = [&](bool write) {
        return directDiskIO(disk, ov, m, stage, 2, write, off, sizeof(buf.bytes), buf, &fail);
    };
    memset(buf.bytes, 0xa5, sizeof(buf.bytes));
    assert(transfer(false) == 1024 && !fail);
    for (auto b : buf.bytes) assert(!b);
    memset(buf.bytes, 0x45, sizeof(buf.bytes));
    assert(transfer(true) == 1024 && !fail);
    assert(m.writes.size() == 4 && m.writes[0] == kPayload + kMain + 1);
    assert(m.writes[1] == 1 + (kMain >> 15) && m.writes[2] == kPayload + kMain + 2);
    assert(m.blocks[kPayload + kMain + 1][3583] == 0 && m.blocks[kPayload + kMain + 2][512] == 0);
    memset(buf.bytes, 0, sizeof(buf.bytes));
    assert(transfer(false) == 1024 && !fail);
    for (auto b : buf.bytes) assert(b == 0x45);
    m.fault = kPayload + kMain + 1;
    assert(!transfer(true) && fail);
    assert(!directDiskIO(disk, ov, m, stage, 2, true, disk.bytes - 512, 1024, buf, &fail));
    assert(m.writes.size() == 4);
    m.fault = ~0ULL;
    ColdBoot boot;
    assert(boot.reopen(m) && boot.overlay.present == 7 && m.policy.installed == 5);
    expectRead(m, boot.overlay, off, 0x45);
}
