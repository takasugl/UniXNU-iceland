// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "IcelandPageDelta.h"
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <vector>
#ifdef NDEBUG
#error "Tests require assertions"
#endif

using iceland_volume::PageDelta;
using Page = std::array<uint8_t,4096>;
constexpr uint64_t first = 262400, end = 78380800;
constexpr size_t record = 8+4096;
static_assert(!std::is_copy_constructible<PageDelta>::value);
static_assert(!std::is_copy_assignable<PageDelta>::value);
static_assert(PageDelta::bytesFor(0) == 0);
static_assert(PageDelta::bytesFor(8) >= 8*record);
static PageDelta session;

static Page page(uint32_t value) {
    Page result;
    for (size_t i = 0; i < result.size(); ++i)
        result[i] = uint8_t((value >> (8*(i%4))) + i);
    return result;
}

static void check(const PageDelta &d, uint64_t p, bool staged, uint32_t value) {
    const auto *ptr = d.find(p, staged);
    assert(ptr && !memcmp(ptr, page(value).data(), 4096));
}

static void init() {
    constexpr size_t n = PageDelta::bytesFor(1);
    static uint8_t buffer[n+2];
    memset(buffer, 0xcc, sizeof(buffer));
    auto &d = session;
    assert(!d.records() && !d.count() && !d.find(first, true));
    assert(!d.commit() && !d.abort() && !d.stage(first, page(0).data()));
    assert(!d.init(nullptr, n, 1) && !d.init(buffer, n, 0));
    assert(!d.init(buffer+1, n-1, 1) && !d.init(buffer, n, UINT32_MAX));
    assert(!d.init(buffer, SIZE_MAX, 1));
    assert(!d.init(&d, n, 1));
    assert(d.init(buffer+1, n, 1));
    assert(d.records() == buffer+1 && !d.count());
    assert(!d.find(first, true) && !d.find(end-1, false));
    assert(d.commit() && d.abort());
    assert(d.stage(first, page(11).data()) && d.commit());
    assert(!d.init(buffer+1, n, 1));
    check(d, first, false, 11);
    assert(!d.stage(first, page(22).data()) && !d.commit() && d.abort());
    assert(d.count() == 1 && buffer[0] == 0xcc && buffer[n+1] == 0xcc);
    check(d, first, true, 11);
}

static void versions() {
    PageDelta d;
    uint8_t buf[PageDelta::bytesFor(8)] = {};
    assert(d.init(buf, sizeof(buf), 8));
    Page input = page(1);
    assert(d.stage(first, input.data()));
    input.fill(0);
    assert(!d.find(first, false));
    check(d, first, true, 1);
    assert(d.stage(first, page(2).data()) && d.stage(end-1, page(3).data()));
    assert(d.count() == 3 && d.commit());
    const auto *prior = d.find(first, false);
    check(d, first, false, 2);
    check(d, end-1, false, 3);
    assert(d.stage(first, page(4).data()));
    assert(d.stage(first+1, d.find(first, true)));
    assert(d.stage(first, page(6).data()));
    check(d, first, true, 6);
    check(d, first+1, true, 4);
    assert(!d.find(first+1, false) && d.find(first, false) == prior);
    assert(d.abort() && d.count() == 3);
    check(d, first, true, 2);
    assert(!d.find(first+1, true));
    assert(d.stage(end-1, page(4).data()) && d.stage(first, prior));
    assert(d.count() == 5 && d.commit());
    check(d, first, false, 2);
    check(d, end-1, false, 4);
    const uint64_t pages[] = {first,first,end-1,end-1,first};
    const unsigned values[] = {1,2,3,4,2};
    for (size_t i = 0; i < 5; ++i) {
        const auto *row = d.records()+record*i;
        for (unsigned j = 0; j < 8; ++j) assert(row[j] == uint8_t(pages[i] >> (8*j)));
        assert(!memcmp(row+8, page(values[i]).data(), 4096));
    }
}

static void rejected() {
    PageDelta d;
    uint8_t buf[PageDelta::bytesFor(4)];
    assert(d.init(buf, sizeof(buf), 4));
    assert(!d.stage(first, reinterpret_cast<const uint8_t *>(UINTPTR_MAX-4094)));
    assert(!d.commit() && d.abort());
    assert(d.stage(first, page(1).data()) && d.commit());
    for (uint64_t p : std::array<uint64_t,6>{0, first-1, end, end+1, UINT64_MAX, first}) {
        assert(d.stage(first, page(2).data()) && d.stage(first+1, page(3).data()));
        assert(!d.stage(p, p == first ? nullptr : page(7).data()));
        assert(!d.commit() && !d.stage(first, page(8).data()) && !d.commit());
        assert(d.count() == 1 && !d.find(first+1, true));
        if (p != first) assert(!d.find(p, true) && !d.find(p, false));
        check(d, first, true, 1);
        assert(d.abort());
    }
    for (int i = 2; i <= 4; ++i) assert(d.stage(first+i, page(i).data()));
    assert(!d.stage(first, page(9).data()) && !d.commit() && d.count() == 1);
    assert(!d.find(first+2, true) && !d.find(first+4, false) && d.abort());
    for (int i = 2; i <= 4; ++i) assert(d.stage(first+i, page(i+10).data()));
    assert(d.commit() && d.count() == 4);
    for (int i = 2; i <= 4; ++i) check(d, first+i, false, i+10);
    check(d, first, false, 1);
}

// Fault injection in caller-owned scratch. Use the journal to find the
// actual slot, including after a collision. Never assume aligned pointers.
struct Fault {
    static constexpr size_t limit = 8, bytes = PageDelta::bytesFor(limit);
    static constexpr size_t stride = (bytes/limit-record-sizeof(size_t))/2;
    uint8_t buf[bytes+2] = {};
    PageDelta delta;
    Fault() {
        assert(delta.init(buf+1, bytes, limit));
        assert(delta.stage(first, page(1).data()) && delta.stage(first+1, page(2).data()));
        assert(delta.commit());
        assert(delta.stage(first, page(3).data()) && delta.stage(first+2, page(4).data()));
        assert(delta.stage(first, page(5).data()));
    }
    uint8_t *entry(size_t i) { return buf+1+record*limit+i*sizeof(size_t); }
    size_t bucket(size_t i) {
        size_t n;
        memcpy(&n, entry(i), sizeof(n));
        assert(n < 2*limit);
        return n;
    }
    void redirect(size_t i, size_t n) { memcpy(entry(i), &n, sizeof(n)); }
    void set(size_t i, uint32_t latest, uint32_t committed) {
        auto *slot = entry(limit)+bucket(i)*stride;
        memcpy(slot, &latest, sizeof(latest));
        memcpy(slot+4, &committed, sizeof(committed));
    }
    void terminal() {
        assert(!delta.commit() && !delta.abort() && !delta.stage(first, page(9).data()));
        assert(!delta.init(buf+1, bytes, limit));
        assert(!delta.count() && !delta.records());
        assert(!buf[0] && !buf[bytes+1]);
    }
};

static void badIndex() {
    for (auto pair : std::array<std::array<uint32_t,2>,11>{
             {{0,1}, {0,UINT32_MAX}, {0,0}, {5,UINT32_MAX}, {UINT32_MAX,1},
              {5,2}, {2,1}, {1,0}, {5,3}, {3,1}, {5,0}}}) {
        Fault f;
        f.set(0, pair[0], pair[1]);
        assert(!f.delta.find(first, false));
        f.terminal();
    }
}

static void lookup() {
    Fault f;
    const auto &d = f.delta;
    const uint8_t *out = f.buf;
    assert(!PageDelta{}.lookup(first, true, out) && !out);
    for (bool staged : {false, true}) {
        for (uint64_t p : std::array<uint64_t,6>{0,256,first-1,first+3,end,end+255}) {
            out = f.buf;
            assert(d.lookup(p, staged, out) && !out);
        }
        assert(d.lookup(first, staged, out) && out && out == d.find(first, staged));
        assert(!memcmp(out, page(staged ? 5 : 1).data(), 4096));
        assert(d.lookup(first+2, staged, out) && bool(out) == staged);
    }
    // Corrupt the committed page, latest page, or the only record of a
    // pending key. Even an otherwise in-range alternate page is invalid.
    for (size_t i : {0,3,4}) {
        for (bool staged : {false, true}) {
            Fault bad;
            bad.buf[1+i*record] ^= 1;
            out = bad.buf;
            assert(!bad.delta.lookup(i == 3 ? first+2 : first, staged, out) && !out);
            assert(!bad.delta.lookup(first+1, staged, out) && !out);
            bad.terminal();
        }
    }
    Fault atStage;
    atStage.set(0, 0, UINT32_MAX);
    assert(!atStage.delta.stage(first, page(9).data()));
    atStage.terminal();
}

static void badJournal() {
    for (unsigned mode = 0; mode < 6; ++mode) {
        for (unsigned op = 0; op < 3; ++op) {
            Fault f;
            switch (mode) {
                case 0: f.redirect(4, 2*Fault::limit); break;
                case 1: f.redirect(4, SIZE_MAX); break;
                case 2: f.redirect(2, f.bucket(3)); break; // superseded write
                case 3: f.buf[1+2*record] ^= 1; break;
                case 4: f.set(3, UINT32_MAX, 0); break;
                case 5: f.redirect(0, SIZE_MAX); break; // committed back-link
            }
            uint8_t before[sizeof(f.buf)];
            memcpy(before, f.buf, sizeof(before));
            if (!op) assert(!f.delta.commit());
            else if (op == 1) assert(!f.delta.abort());
            else assert(!f.delta.stage(end, page(9).data()));
            f.terminal();
            assert(!memcmp(before, f.buf, sizeof(before)));
        }
    }
}

// Compare every pending and committed hit with a linear host model. Stress
// shared low bits, repeated keys, abort, slot reuse and a full session.
static void many() {
    constexpr unsigned size = 2048;
    std::vector<uint8_t> buf(PageDelta::bytesFor(2*size));
    PageDelta d;
    assert(d.init(buf.data(), buf.size(), 2*size));
    auto address = [](unsigned i) { return first + uint64_t(i)*8192; };
    for (unsigned i = 0; i < size; ++i) assert(d.stage(address(i), page(i).data()));
    assert(d.commit());
    for (unsigned pass = 0; pass < 3; ++pass) {
        std::array<unsigned, 2*size> latest{};
        for (unsigned i = 0; i < size; ++i) {
            unsigned pos = (i*271+pass*519) % (size+size/3);
            if (i % 7 == 0) pos = size;
            latest[pos] = 1+pass*size+i;
            assert(d.stage(address(pos), page(latest[pos]).data()));
        }
        for (unsigned i = 0; i < 2*size; ++i) {
            if (i < size) check(d, address(i), false, i);
            else assert(!d.find(address(i), false));
            if (latest[i] || i < size) check(d, address(i), true, latest[i] ? latest[i] : i);
            else assert(!d.find(address(i), true));
        }
        if (pass < 2) {
            assert(d.abort() && d.count() == size);
            for (unsigned i = 0; i < size; ++i) {
                check(d, address(i), true, i);
                assert(!d.find(address(i+size), true));
            }
        } else {
            assert(d.commit() && d.count() == 2*size);
            for (unsigned i = 0; i < 2*size; ++i)
                if (latest[i]) check(d, address(i), false, latest[i]);
        }
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1], "init")) init();
    else if (!strcmp(argv[1], "versions")) versions();
    else if (!strcmp(argv[1], "rejected")) rejected();
    else if (!strcmp(argv[1], "bad-index")) badIndex();
    else if (!strcmp(argv[1], "lookup")) lookup();
    else if (!strcmp(argv[1], "bad-journal")) badJournal();
    else { assert(!strcmp(argv[1], "many")); many(); }
}
