// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synthetic endpoints, with transaction sequence and same-role reuse
// patterned on a clean multi-transaction Data update.
#include "IcelandTransition.h"
#include <cassert>
#ifdef NDEBUG
#error "Host transition checks require assertions"
#endif
#include <cstdio>
#include <cstring>

using namespace iceland_volume;
constexpr uint64_t mainPage = 262400;

static Snapshot initial() {
    Snapshot s = {};
    s.container[0] = 7;
    s.xid = 49;
    s.omap = mainPage+101;
    s.leaf = mainPage+102;
    const uint32_t roles[] = {1, 64, 16, 8};
    const uint64_t versions[] = {11, 13, 49, 11};
    for (unsigned i = 0; i < 4; ++i) {
        auto &v = s.slots[i];
        v.oid = 1026+2*i;
        v.xid = versions[i];
        v.page = mainPage+200+10*i;
        v.uuid[0] = uint8_t(i+1);
        v.role = roles[i];
        if (i < 2) v.group[0] = 2;
    }
    return s;
}

static Snapshot next(const Snapshot &s) {
    auto n = s;
    ++n.xid;
    n.omap += 20;
    n.leaf += 20;
    ++n.slots[1].page;
    n.slots[1].xid = n.xid;
    return n;
}

static uint64_t &page(Snapshot &s, unsigned i) {
    return !i ? s.omap : i == 1 ? s.leaf : s.slots[i-2].page;
}

static void advance() {
    const auto s = initial();
    auto n = next(s);
    assert(validAdvance(s, n) && !validAdvance(n, s) && !validAdvance(s, s));
    n.slots[3].xid = n.xid;
    n.slots[3].page++;
    assert(validAdvance(s, n));
    n.slots[1] = s.slots[1];
    assert(validAdvance(s, n)); // VM only
    n = s;
    n.xid += 6;
    n.slots[1].xid = n.xid;
    assert(validAdvance(s, n)); // intermediate checkpoints may have retired the pages
    n.slots[3].xid = n.xid-2;
    assert(validAdvance(s, n));
    n.slots[3].xid = s.xid+1;
    assert(!validAdvance(s, n)); // first transaction cannot recycle the live VM page
    n.slots[3].page++;
    assert(validAdvance(s, n));
}

static void alias() {
    auto s = initial();
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = 0; j < 6; ++j) {
            auto n = next(s);
            n.slots[3].xid = n.xid;
            ++n.slots[3].page;
            if (i != j) {
                page(n, i) = page(n, j);
                assert(!validAdvance(s, n));
            }
            n = next(s);
            ++n.slots[3].page;
            n.slots[3].xid = n.xid;
            page(n, i) = page(s, j);
            if (i != j || (i != 2 && i != 4)) assert(!validAdvance(s, n));
            n.xid += 9;
            if (i != j) assert(!validAdvance(s, n));
        }
        const uint64_t bad[] = {0, mainPage-1, mainPage, mainPage+3529017, mainPage+3537992,
            mainPage+3538320, mainPage+3538415, 78380800, UINT64_MAX};
        for (auto offset : bad) {
            auto old = s;
            auto n = next(s);
            page(old, i) = page(n, i) = offset;
            assert(!validAdvance(old, n));
        }
    }
}

static void identities() {
    const auto s = initial();
    auto n = next(s);
    n.container[15]++;
    assert(!validAdvance(s, n));
    n = next(s);
    n.xid = UINT64_MAX;
    assert(!validAdvance(s, n));
    for (unsigned i = 0; i < 4; ++i) {
        for (unsigned field = 0; field < 7; ++field) {
            n = next(s);
            auto &v = n.slots[i];
            switch (field) {
            case 0: ++v.uuid[15]; break;
            case 1: ++v.group[15]; break;
            case 2: v.role ^= 1; break;
            case 3: ++v.oid; break;
            case 4: v.xid = s.slots[i].xid-1; break;
            case 5: v.xid = n.xid+1; break;
            case 6: ++v.page; v.xid = s.slots[i].xid; break;
            }
            assert(!validAdvance(s, n));
        }
        n = next(s);
        n.slots[i].xid = s.xid;
        ++n.slots[i].page;
        assert(!validAdvance(s, n));
        if (i == 0 || i == 2) {
            n.slots[i].xid = n.xid;
            assert(!validAdvance(s, n));
            n.slots[i].page = s.slots[i].page;
            assert(!validAdvance(s, n));
        }
    }
}

static void volumeHeaders() {
    Snapshot s = initial();
    s.xid = 27;
    for (auto &v : s.slots) {
        uint8_t p[4096];
        assert(fread(p, 1, sizeof(p), stdin) == sizeof(p));
        v.oid = checkpoint::u64(p+8);
        v.xid = checkpoint::u64(p+16);
        memcpy(v.uuid, p+240, 16);
        memcpy(v.group, p+1008, 16);
    }
    while (true) {
        const int slot = getchar();
        if (slot == EOF) break;
        const int updated = getchar(), steps = getchar(), expected = getchar();
        auto n = steps == 1 ? next(s) : s;
        n.xid = s.xid+steps;
        n.slots[1] = s.slots[1];
        if (updated != 0) {
            assert(updated == 1 || updated == 3);
            n.slots[updated].xid = n.xid;
            if (steps == 1) ++n.slots[updated].page;
        }
        uint8_t a[4096], b[4096];
        assert(fread(a, 1, 4096, stdin) == 4096 && fread(b, 1, 4096, stdin) == 4096);
        assert(!validVolumeAdvance(s, n, slot, a, b, 4095));
        assert(!validVolumeAdvance(s, n, slot, a, b, 4097));
        assert(!validVolumeAdvance(s, n, slot, nullptr, b, 4096));
        assert(!validVolumeAdvance(s, n, slot, a, nullptr, 4096));
        assert(!validVolumeAdvance(n, s, slot, b, a, 4096));
        assert(validVolumeAdvance(s, n, slot, a, b, 4096) == bool(expected));
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1], "volume")) { volumeHeaders(); return 0; }
    if (!strcmp(argv[1], "container")) {
        const auto s = initial(), n = next(s);
        uint8_t one[4096], two[4096];
        assert(fread(one, 1, 4096, stdin) == 4096 && fread(two, 1, 4096, stdin) == 4096);
        assert(!validContainerAdvance(s, n, nullptr, two, 4096));
        assert(!validContainerAdvance(s, n, one, nullptr, 4096));
        assert(!validContainerAdvance(s, n, one, two, 4095));
        assert(!validContainerAdvance(s, n, one, two, 4097));
        return validContainerAdvance(s, n, one, two, 4096) ? 0 : 1;
    }
    if (!strcmp(argv[1], "advance")) advance();
    else if (!strcmp(argv[1], "alias")) alias();
    else { assert(!strcmp(argv[1], "identity")); identities(); }
}
