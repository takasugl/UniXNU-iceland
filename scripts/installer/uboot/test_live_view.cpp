// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <array>
#include <cassert>
#include <cstdio>
#include <map>
#include <vector>
#include "IcelandLiveView.h"
#ifdef NDEBUG
#error "Host tests require assertions"
#endif

using namespace iceland_volume;
using Page = std::array<uint8_t, 4096>;
constexpr auto first = checkpoint::mainPage;
struct Memory {
    std::map<uint64_t, Page> lower, pending;
    bool badRead = false, badSync = false, badWrite = false;
    unsigned syncs = 0;
    bool read(uint64_t b, uint8_t *out, bool staged) {
        if (badRead) return false;
        const auto &data = staged && pending.count(b) ? pending : lower;
        if (!data.count(b)) return false;
        memcpy(out, data.at(b).data(), 4096);
        return true;
    }
    bool stage(uint64_t b, const uint8_t *in) {
        if (badWrite) return false;
        memcpy(pending[b].data(), in, 4096);
        return true;
    }
    bool sync() { ++syncs; return !badSync; }
};

int main(int argc, char **argv) {
    assert(argc == 2);
    uint32_t bytes, count;
    assert(fread(&bytes, 4, 1, stdin) && fread(&count, 4, 1, stdin));
    assert(bytes == 272 && count == 106);
    std::vector<uint8_t> raw(bytes);
    assert(fread(raw.data(), bytes, 1, stdin));
    VolumeMap m;
    auto exact = [](void *p, const uint8_t *data, size_t n) { return p == data && n == 272; };
    assert(m.load(raw.data(), bytes, exact, raw.data()));
    Memory base;
    std::map<uint64_t, Page> delta;
    while (count--) {
        uint64_t p;
        Page old, next;
        assert(fread(&p, 8, 1, stdin) && fread(&old, 4096, 1, stdin) && fread(&next, 4096, 1, stdin));
        base.lower[p] = old;
        if (p == first || (next != old && next != Page{})) delta[p] = next;
    }
    using View = LiveView<Memory>;
    uint8_t scratch[kLiveScratch];
    Snapshot s{};
    auto read = [](void *ctx, uint64_t p, uint8_t *out) { return static_cast<Memory *>(ctx)->read(p, out, false); };
    assert(checkpointMatches(m, read, &base, scratch, sizeof(scratch), nullptr, &s));
    auto run = [&](auto test, unsigned slot = 1) {
        Memory io = base;
        View view(m, io);
        assert(view.open(s, slot, scratch, sizeof(scratch)));
        test(view, io);
    };
    Page sample{};
    Snapshot result{};
    const auto cpm = first+checkpoint::desc+2;
    auto push = [&](View &v, uint64_t p) { return v.write(p, 1, delta.at(p).data()); };
    auto fill = [&](View &v) {
        for (auto &e : delta) if (e.first != first) assert(push(v, e.first));
        assert(push(v, first));
    };
    if (!strcmp(argv[1], "valid")) {
        run([&](View &v, Memory &io) {
            assert(v.read(first, 1, sample.data()) && sample == base.lower[first]);
            assert(v.flush());
            fill(v);
            assert(v.read(first, 1, sample.data()) && sample == delta[first]);
            assert(v.finish(result) && result.xid == s.xid+1 && io.syncs >= 2);
            assert(!v.write(first, 1, sample.data()) && !v.flush() && !v.finish(result));
        });
    } else if (!strcmp(argv[1], "sequence")) {
        run([&](View &v, Memory &) { assert(!push(v, cpm+1) && !v.flush()); });
        run([&](View &v, Memory &) {
            for (auto &e : delta) if (e.first != first) assert(push(v, e.first));
            assert(v.flush() && !v.finish(result));
        });
        run([&](View &v, Memory &) {
            assert(push(v, cpm) && !push(v, cpm+1) && !v.flush());
        });
        run([&](View &v, Memory &) {
            fill(v);
            assert(!push(v, first+211) && !v.finish(result));
        });
    } else if (!strcmp(argv[1], "fail")) {
        run([&](View &v, Memory &io) {
            io.badRead = true;
            assert(!v.read(first, 1, sample.data()));
            io.badRead = false;
            assert(!v.read(first, 1, sample.data()) && !v.finish(result));
        });
        run([&](View &v, Memory &io) {
            io.badSync = true;
            fill(v);
            assert(!v.flush());
            io.badSync = false;
            assert(!v.finish(result));
        });
        run([&](View &v, Memory &io) {
            io.badWrite = true;
            assert(!v.write(first, 1, sample.data()) && !v.flush());
        });
    } else if (!strcmp(argv[1], "bounds")) {
        for (uint64_t b : std::array<uint64_t,7>{0, first-1, first+200, first+220,
                                                 first+checkpoint::blocks, UINT64_MAX, 256})
            run([&](View &v, Memory &io) {
                assert(!v.write(b, 1, sample.data()) && io.pending.empty() && !v.flush());
            });
        run([&](View &v, Memory &io) {
            std::array<Page,2> pair{};
            assert(!v.write(first+199, 2, pair.data()) && io.pending.empty());
        });
        for (unsigned slot : {0u,2u,4u}) {
            View v(m, base);
            assert(!v.open(s, slot, scratch, sizeof(scratch)) && !v.flush());
        }
    } else {
        assert(!strcmp(argv[1], "reject"));
        run([&](View &v, Memory &) {
            for (const auto &e : delta)
                if (e.first != first && e.first != cpm+1) assert(push(v, e.first));
            assert(!push(v, cpm+1) && !v.finish(result));
        }, 3);
        run([&](View &v, Memory &) { assert(!push(v, first) && !v.finish(result)); });
        run([&](View &v, Memory &io) {
            fill(v);
            io.pending[first+211][100] ^= 1;
            assert(!v.finish(result) && !result.xid && !v.flush());
        });
        ++s.xid;
        View v(m, base);
        assert(!v.open(s, 1, scratch, sizeof(scratch)));
    }
}
