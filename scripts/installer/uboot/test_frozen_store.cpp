// SPDX-License-Identifier: BSD-2-Clause-Patent
// No real media. Each simulated physical page is filled with its test byte.
#include <cassert>
#ifdef NDEBUG
#error "Host reader tests require assertions"
#endif
#include <cstdio>
#include <cstring>
#include <type_traits>
#include <vector>
#include "IcelandFrozenStore.h"
#include "test_sha384.h"

using iceland_frozen::Store;
static_assert(std::is_trivial_v<Store>);
static constinit Store store{};
static constexpr size_t page = 4096, chunk = 32*page;
static constexpr uint64_t endBlock = 78383449, primary = 2393+262400;
static uint8_t scratch[chunk], output[70*page+1];
static constexpr uint8_t sentinel = 0xac;

static void check(const uint8_t *p, size_t size, uint8_t value) {
    for (size_t i = 0; i < size; ++i) assert(p[i] == value);
}

struct Raw {
    unsigned calls = 0, fail = 0;
    uint64_t corrupt = UINT64_MAX, next = 0;
    bool emptyTail = false;

    uint8_t value(uint64_t n) const {
        const auto i = n/32;
        if (i == 0 || i == primary/32 || (!emptyTail && (i == 1 || i == 3 || i >= endBlock/32-1)))
            return 1+n%251;
        return 0;
    }
    bool read(uint64_t first, uint32_t count, void *dst) {
        assert(first == next && first < endBlock && count && count <= endBlock-first);
        const auto left = first/32 == endBlock/32 ? endBlock-first : 32-first%32;
        assert(count == (left > 28 ? 28 : left));
        assert(dst == scratch + first%32*page);
        ++calls;
        for (; next < first+count; ++next) {
            uint8_t *p = scratch + next%32*page;
            memset(p, value(next), page);
            if (next == corrupt) p[page-1] ^= 1;
        }
        return calls != fail;
    }
};

static Sha384Stream bounded(Hash &h) {
    auto sha = h.stream();
    sha.update = [](void *ctx, const uint8_t *p, size_t n) {
        assert(n <= chunk);
        return Hash::update(ctx, p, n);
    };
    return sha;
}

static void run(uint64_t first, uint32_t count, bool emptyTail=false, unsigned ioFail=0,
                uint64_t corrupt=UINT64_MAX, unsigned hashFail=0) {
    Raw raw{0, ioFail, corrupt, first/32*32, emptyTail};
    Hash h;
    h.fail = hashFail;
    memset(output, sentinel, sizeof(output));
    memset(scratch, sentinel, chunk);
    assert(count <= 70);
    bool ok = store.read(raw, first, count, output, scratch, bounded(h));
    if (ioFail || hashFail || corrupt != UINT64_MAX) {
        assert(!ok && raw.calls);
        assert(!ioFail || raw.calls == ioFail);
        assert(!hashFail || h.calls == hashFail);
        check(scratch, chunk, 0);
        const auto start = (raw.next-1)/32*32;
        const size_t prefix = start > first ? (start-first)*page : 0;
        check(output, prefix, 0);
        check(output+prefix, sizeof(output)-prefix, sentinel);
    } else {
        const auto stop = (first+count+31)/32*32;
        assert(ok && raw.next == (stop > endBlock ? endBlock : stop));
        for (unsigned i = 0; i < count; ++i) check(output+i*page, page, raw.value(first+i));
        check(output+count*page, sizeof(output)-count*page, sentinel);
    }
}

static void input(void *p, size_t n) {
    assert(fread(p, 1, n, stdin) == n);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    uint8_t digest[48], pin[48], id[16];
    uint64_t gen, xid, size;
    input(digest, 48); input(pin, 48); input(id, 16);
    input(&gen, 8); input(&xid, 8); input(&size, 8);
    assert(size < 1024*1024);
    std::vector<uint8_t> index(size+1);
    auto *p = index.data()+1; // Deliberately unaligned.
    input(p, size);
    Hash h;
    Raw raw;
    const auto sha = bounded(h);
    auto unloaded = [&]() {
        assert(!store.read(raw, 0, 1, output, scratch, sha) && !raw.calls);
    };
    auto load = [&](const Sha384Stream &hash) {
        return store.load(p, size, digest, pin, id, gen, xid, hash);
    };
    unloaded();
    if (!strcmp(argv[1], "reject")) {
        assert(!load(sha));
        unloaded();
        return 0;
    }
    assert(load(sha));
    if (!strcmp(argv[1], "large")) {
        assert(h.calls >= 4);
        return 0;
    }
    if (!strcmp(argv[1], "empty-tail")) {
        run(endBlock-1, 1, true);
        run(endBlock-1, 1, true, 0, endBlock-25);
        return 0;
    }
    assert(!strcmp(argv[1], "reads"));
    const unsigned steps = h.calls;
    for (unsigned i = 1; i <= steps; ++i) {
        Hash broken;
        broken.fail = i;
        assert(!load(bounded(broken)) && broken.calls == i);
        unloaded();
        assert(load(sha));
    }
    run(0, 1); run(31, 2); run(30, 69); run(primary, 1);
    run(endBlock-26, 26); run(endBlock-1, 1);
    for (unsigned i = 1; i <= 8; ++i) run(30, 69, false, i);
    for (unsigned i = 1; i <= 6; ++i) run(31, 2, false, 0, UINT64_MAX, i);
    run(31, 2, false, 0, 0);
    run(31, 2, false, 0, 63);
    run(64, 1);
    run(64, 1, false, 0, 95);
    run(63, 34, false, 0, 95);
    run(endBlock-1, 1, false, 0, endBlock-25);

    memset(output, sentinel, sizeof(output));
    memset(scratch, sentinel, chunk);
    auto bad = [&](uint64_t block, uint32_t count, void *dst, void *tmp) {
        assert(!store.read(raw, block, count, dst, tmp, sha) && !raw.calls);
    };
    bad(0, 0, output, scratch);
    bad(endBlock-1, 2, output, scratch);
    bad(endBlock, 1, output, scratch);
    bad(UINT64_MAX, 2, output, scratch);
    bad(0, UINT32_MAX, output, scratch);
    auto *invalid = reinterpret_cast<uint8_t *>(UINTPTR_MAX-32);
    for (auto *buf : {static_cast<uint8_t *>(nullptr), invalid, p+size-1,
                      reinterpret_cast<uint8_t *>(&store)}) {
        bad(0, 1, buf, scratch);
        bad(0, 1, output, buf);
    }
    bad(0, 1, output, output+page-1);
    bad(0, 1, output+chunk-1, output);
    for (unsigned i = 0; i < 4; ++i) {
        auto broken = sha;
        if (i == 0) broken.begin = nullptr;
        if (i == 1) broken.update = nullptr;
        if (i == 2) broken.finish = nullptr;
        if (i == 3) {
            broken.ctx = nullptr;
            broken.begin = [](void *) { return false; };
        }
        assert(!store.read(raw, 0, 1, output, scratch, broken) && !raw.calls);
        assert(!load(broken));
        unloaded();
        assert(load(sha));
    }
    for (auto *ptr : {static_cast<uint8_t *>(nullptr), invalid}) {
        assert(!store.load(ptr, size, digest, pin, id, gen, xid, sha));
        unloaded();
    }
    assert(!store.load(p, SIZE_MAX, digest, pin, id, gen, xid, sha));
    assert(load(sha));
    digest[0] ^= 1;
    assert(!load(sha));
    unloaded();
    check(output, sizeof(output), sentinel);
    check(scratch, chunk, sentinel);
}
