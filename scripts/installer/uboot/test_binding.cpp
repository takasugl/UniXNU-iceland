// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only synthetic registry and checkpoint lifecycle tests.
#include <cassert>
#include <initializer_list>
#ifdef NDEBUG
#error "Binding tests require assertions"
#endif
#include "IcelandBinding.h"

using namespace iceland_media;
constexpr uint64_t provider = 0x100000001ULL;
constexpr uint32_t roles[] = {1,64,16,8};
const char *const ids[] = {
    "00000000-0000-0000-0000-0000000000A1", "00000000-0000-0000-0000-0000000000B2",
    "00000000-0000-0000-0000-0000000000C3", "00000000-0000-0000-0000-0000000000D4"
};

struct Fixture {
    iceland_volume::Snapshot s = {};
    Media m[4] = {};
    Binding b = {};
    Fixture() {
        s.xid = 13;
        s.omap = 270000;
        s.leaf = 270001;
        s.container[0] = 1;
        for (unsigned i=0; i<4; i++) {
            auto &v = s.slots[i];
            v.oid = 1026+i;
            v.xid = 11;
            v.page = 280000+i;
            v.role = roles[i];
            assert(parseUUID(ids[i], v.uuid));
            m[i].id = 10+i;
            m[i].provider = provider;
            m[i].container = 9;
            m[i].dev = 0x01000010+i;
            memcpy(m[i].uuid, v.uuid, 16);
        }
        for (unsigned i=0; i<2; i++) memcpy(s.slots[i].group, s.slots[1].uuid, 16);
    }
    bool observe(unsigned i=0, bool complete=true) {
        return b.observe(provider, s, complete, m, m[0].dev, m[i].dev, ids[i], roles[i]);
    }
};

static void normal() {
    Fixture stopped;
    stopped.b.stop(provider);
    assert(!stopped.b.begin(provider, stopped.s));
    Fixture inFlight;
    assert(inFlight.b.begin(provider, inFlight.s));
    uint64_t pending = 0;
    iceland_volume::Snapshot copy{};
    assert(inFlight.b.request(pending, copy));
    inFlight.b.stop(provider);
    assert(!inFlight.b.observe(pending, copy, true, inFlight.m, inFlight.m[0].dev,
                                inFlight.m[0].dev, ids[0], roles[0]));
    uint8_t noGroup[16];
    assert(parseUUID("00000000-0000-0000-0000-000000000000", noGroup));
    assert(iceland_volume::checkpoint::empty(noGroup, 16));
    Fixture f;
    assert(!f.observe());
    assert(f.b.begin(provider, f.s));
    uint64_t p = 0;
    iceland_volume::Snapshot q = {};
    assert(f.b.request(p, q) && p == provider && iceland_volume::sameSnapshot(f.s, q));
    assert(!f.observe(0, false)); // not all IOMedia have appeared yet
    for (unsigned i=0; i<4; ++i) assert(f.observe(i));
    assert(f.b.observe(provider, f.s, true, f.m, f.m[0].dev, f.m[2].dev,
                       "00000000-0000-0000-0000-0000000000c3", 16));
    f.b.stop(provider+1);
    assert(f.observe());
    f.b.stop(provider);
    assert(!f.observe() && !f.b.begin(provider, f.s));
    assert(!f.b.request(p, q) && !p && !q.xid);
}

static void rejectRequest() {
    Fixture f;
    assert(f.b.begin(provider, f.s));
    for (unsigned i=0; i<4; ++i) {
        const auto root = f.m[0].dev;
        const auto wrong = (i+1)%4;
        for (const char *s : {static_cast<const char *>(nullptr), "", "xyz", "00000000-0000-0000-0000-0000000000XX",
                       "00000000-0000-0000-0000-0000000000A10", "000000000000-0000-0000-0000000000A1",
                       ids[wrong]})
            assert(!f.b.observe(provider, f.s, true, f.m, root, f.m[i].dev, s, roles[i]));
        assert(!f.b.observe(provider, f.s, true, f.m, root+1, f.m[i].dev, ids[i], roles[i]));
        assert(!f.b.observe(provider, f.s, true, f.m, root, f.m[wrong].dev, ids[i], roles[i]));
        assert(!f.b.observe(provider, f.s, true, f.m, root, f.m[i].dev, ids[i], roles[wrong]));
        assert(f.observe(i));
    }
}

static void invalid() {
    for (unsigned i=0; i<4; i++) {
        for (unsigned fault=0; fault<12; fault++) {
            Fixture f;
            assert(f.b.begin(provider, f.s));
            auto &v = f.m[i];
            auto &other = f.m[(i+1)%4];
            switch (fault) {
                case 0: v.id = other.id; break;
                case 1: v.dev = other.dev; break;
                case 2: v.container++; break;
                case 3: v.provider++; break;
                case 4: v.dev = UINT32_MAX; break;
                case 5: v.id = v.container; break;
                case 6: v.id = provider; break;
                case 7: v.uuid[15]++; break;
                case 8: v.dev = 0; break;
                case 9: v.id = 0; break;
                case 10: v.container = 0; break;
                case 11: v.provider = 1; break;
            }
            assert(!f.observe());
        }
    }
    Fixture f;
    assert(!f.b.begin(0, f.s));
    for (unsigned i=0; i<4; ++i) {
        Fixture x;
        x.s.slots[i].role = 0;
        assert(!x.b.begin(provider,x.s));
        Fixture y;
        y.s.slots[i].group[0]++;
        assert(!y.b.begin(provider,y.s));
    }
}

static void change() {
    for (unsigned fault=0; fault<7; ++fault) {
        Fixture f;
        assert(f.b.begin(provider, f.s) && f.observe());
        const auto slot = f.m[3];
        auto s = f.s;
        switch (fault) {
            case 0: f.m[3].id++; break;
            case 1: f.m[3].dev++; break;
            case 2: for (auto &v : f.m) v.container=200; break;
            case 3: f.s.xid++; break;
            case 4: f.s.slots[1].page++; break;
            case 5: f.s.container[2]++; break;
            case 6: break;
        }
        assert(!f.observe(0, fault != 6));
        f.s = s;
        f.m[3] = slot;
        for (auto &v : f.m) v.container=9;
        assert(!f.observe());
        assert(!f.b.begin(provider, f.s));
    }
}
int main(int argc, char **argv) {
    assert(argc == 2);
    if (!strcmp(argv[1],"normal")) normal();
    else if (!strcmp(argv[1],"request")) rejectRequest();
    else if (!strcmp(argv[1],"invalid")) invalid();
    else if (!strcmp(argv[1],"change")) change();
    else return 1;
}
