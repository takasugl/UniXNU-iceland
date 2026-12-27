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
    assert(bytes == 272 && count >= 105 && count <= 107);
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
    static VolumeMap staticMap;
    static Memory staticIO;
    constexpr View constant(staticMap, staticIO);
    assert(!constant.primary());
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
    auto is = [&](const char *name) { return !strcmp(argv[1], name); };
    auto advance = [&](View &v, const auto &pages) {
        for (const auto &e : pages)
            if (e.first != first && !v.write(e.first, 1, e.second.data())) return false;
        return true;
    };
    auto seal = [&](View &v, const auto &pages) {
        assert(!v.primary() && v.write(first, 1, pages.at(first).data()) && v.primary());
        assert(v.finish(result) && !v.primary());
    };
    if (is("data") || is("vm") || is("both") || is("idle")) {
        for (unsigned mode : {0u,1u,2u,3u}) {
            // 0 = shared Data, 2 = shared Data+VM, 1/3 = single volume.
            Memory io = base;
            View v(m, io);
            if (mode == 1 || mode == 3) assert(v.open(s, mode, scratch, sizeof(scratch)));
            else assert(v.openShared(s, scratch, sizeof(scratch)));
            if (mode == 2) assert(v.allowVM());
            const bool ok = !is("idle") && (mode == 2 || (mode == 3 ? is("vm") : is("data")));
            assert(advance(v, delta) == ok && !v.primary());
            if (!ok) {
                assert(!v.allowVM() && !v.finish(result) && !result.xid);
                continue;
            }
            seal(v, delta);
            assert(result.xid == s.xid+1 && !v.allowVM());
            assert((result.slots[1].xid == result.xid) == !is("vm"));
            assert((result.slots[3].xid == result.xid) == !is("data"));
        }
        if (is("both")) {
            // Neither a half-written checkpoint nor a sealed primary can
            // authorize a newly added volume.
            {
                Memory io = base;
                View v(m, io);
                assert(v.openShared(s, scratch, sizeof(scratch)) && push(v, cpm));
                assert(!v.allowVM() && !v.flush());
            }
            {
                Memory io = base;
                View v(m, io);
                assert(v.openShared(s, scratch, sizeof(scratch)) && v.allowVM());
                fill(v);
                assert(v.primary() && !v.allowVM() && !v.primary() && !v.finish(result));
            }
            Memory io = base;
            View v(m, io);
            assert(v.openShared(s, scratch, sizeof(scratch)) && v.allowVM());
            fill(v);
            io.pending[first+231][100] ^= 1;
            assert(v.primary() && !v.finish(result) && !result.xid && !v.primary());
            assert(!v.reopen(s, 0, scratch, sizeof(scratch)));
            run([&](View &one, Memory &) { assert(!one.allowVM() && !one.flush()); });
            View fresh(m, base);
            assert(!fresh.allowVM() && !fresh.openShared(s, scratch, sizeof(scratch)));
        }
    } else if (is("follow") || is("idle-follow") || is("again")) {
        std::map<uint64_t,Page> next;
        uint64_t p;
        while (fread(&p, 8, 1, stdin)) assert(fread(next[p].data(), 4096, 1, stdin));
        assert(next.size() == (is("idle-follow") ? 5 : 6));
        if (!is("again")) {
            Memory io = base;
            View v(m, io);
            assert(v.openShared(s, scratch, sizeof(scratch)) && advance(v, delta));
            assert(!v.primary() && v.allowVM());
            if (is("idle-follow")) {
                assert(!advance(v, next) && !v.finish(result));
            } else {
                assert(advance(v, next));
                seal(v, next);
                assert(result.xid == s.xid+2 && result.slots[1].xid == s.xid+1 &&
                       result.slots[3].xid == s.xid+2);
            }
            return 0;
        }
        View fresh(m, base);
        assert(!fresh.reopen(s, 0, scratch, sizeof(scratch)));
        for (const auto *name : {"both","data","vm","single","stale","wrong","invalid","active"}) {
            Memory io = base;
            View v(m, io);
            assert(v.openShared(s, scratch, sizeof(scratch)) && v.allowVM() && advance(v, delta));
            if (!strcmp(name, "active")) {
                assert(!v.reopen(s, 1, scratch, sizeof(scratch)) && !v.flush());
                continue;
            }
            seal(v, delta);
            const bool stale = !strcmp(name, "stale"), wrong = !strcmp(name, "wrong");
            if (!stale) {
                for (const auto &e : io.pending) io.lower[e.first] = e.second;
                io.pending.clear();
            }
            if (wrong) result.slots[1].xid--;
            unsigned slot = !strcmp(name, "single") ? 1 : !strcmp(name, "vm") ? 3 :
                            !strcmp(name, "invalid") ? 2 : 0;
            if (stale || wrong || slot == 2) {
                assert(!v.reopen(result, slot, scratch, sizeof(scratch)) && !v.flush());
                continue;
            }
            assert(v.reopen(result, slot, scratch, sizeof(scratch)) && !v.primary());
            if (!strcmp(name, "both")) assert(v.allowVM());
            if (slot == 1 || !strcmp(name, "data")) {
                assert(!advance(v, next) && !v.finish(result));
                continue;
            }
            assert(advance(v, next));
            seal(v, next);
            assert(result.xid == s.xid+2);
        }
    } else if (!strcmp(argv[1], "valid")) {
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
