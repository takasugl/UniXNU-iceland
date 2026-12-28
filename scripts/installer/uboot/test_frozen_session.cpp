// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only lifecycle and fault tests using a synthetic, pinned store.
#include <cassert>
#include <cstdio>
#include <vector>
#include "test_sha384.h"
#include "IcelandFrozenSession.h"
#ifdef NDEBUG
#error "Assertions required"
#endif
using namespace iceland_frozen;
using namespace iceland_media;
static const char *const names[] = {
    "00000000-0000-0000-0000-0000000000A1", "00000000-0000-0000-0000-0000000000B2",
    "00000000-0000-0000-0000-0000000000C3", "00000000-0000-0000-0000-0000000000D4"
};
constexpr uint64_t provider = 17;
struct Raw {
    bool corrupt = false;
    unsigned calls = 0;
    bool read(uint64_t b, uint32_t n, void *out) {
        assert(n && n <= 28);
        ++calls;
        memset(out, 0, n*4096);
        if (!b) static_cast<uint8_t *>(out)[0] = corrupt ? 1 : 42;
        return true;
    }
};

int main() {
    uint8_t digest[48], pin[48], index[224];
    for (auto *p : {digest,pin}) assert(fread(p, 1, 48, stdin) == 48);
    assert(fread(index, 1, sizeof(index), stdin) == sizeof(index) && getchar() == EOF);
    Snapshot s{};
    s.xid = 13;
    s.container[0] = 1;
    s.omap = 270000;
    s.leaf = 270001;
    Media m[4]{};
    constexpr unsigned roles[] = {1,64,16,8};
    for (unsigned i=0; i<4; ++i) {
        auto &v=s.slots[i];
        v.oid=1026+i;
        v.xid=11;
        v.page=280000+i;
        v.role=roles[i];
        assert(parseUUID(names[i], v.uuid));
        m[i].id=20+i;
        m[i].provider=provider;
        m[i].container=9;
        m[i].dev=121+i;
        memcpy(m[i].uuid, v.uuid, 16);
    }
    for (unsigned i=0; i<2; ++i) memcpy(s.slots[i].group, s.slots[1].uuid, 16);
    std::vector<uint8_t> scratch(32*4096);
    for (unsigned mode=0; mode<15; ++mode) {
        Hash hash;
        Session auth{};
        Raw io;
        Snapshot current{};
        uint64_t id;
        auto request = [&] { return auth.request(id,current); };
        auto check = [&](unsigned i) {
            return auth.check(provider, s, true, m, m[0].dev, m[i].dev, names[i], roles[i]);
        };
        assert(!request() && !check(0));
        if (mode==0) digest[3]^=1;
        const bool opened=auth.open(index,sizeof(index),digest,pin,s.container,5,s.xid,hash.stream());
        if (!mode) {
            digest[3]^=1;
            assert(!opened && !auth.open(index,sizeof(index),digest,pin,s.container,5,s.xid,hash.stream()));
            continue;
        }
        assert(opened && !request());
        if (mode==1) { auth.revoke(); assert(!auth.publish(provider,s)); continue; }
        if (mode==2) { auto other=s; ++other.xid; assert(!auth.publish(provider,other)); continue; }
        assert(auth.publish(provider,s) && request() && id==provider);
        if (mode==3) {
            assert(!auth.observe(provider,s,false,m,m[0].dev,m[0].dev,names[0],1) && request());
            assert(auth.observe(provider,s,true,m,m[0].dev,m[0].dev,names[0],1));
            assert(!check(2));
            assert(!auth.observe(provider,s,false,m,m[0].dev,m[0].dev,names[0],1) && !request());
            uint8_t dst[4096];
            assert(!auth.read(io,0,1,dst,scratch.data(),hash.stream()));
            continue;
        }
        assert(!check(2) && !check(1) && !check(3));
        assert(!auth.check(provider,s,true,m,m[0].dev,m[0].dev,names[2],1));
        assert(!auth.check(provider,s,true,m,m[1].dev,m[0].dev,names[0],1));
        assert(check(0) && check(2) && check(1) && check(3));
        assert(!auth.check(provider,s,true,m,m[0].dev,m[2].dev,names[2],1));
        uint8_t page[4096];
        assert(auth.read(io,0,1,page,scratch.data(),hash.stream()) && page[0]==42);
        switch(mode) {
        case 4: ++m[1].id; assert(!check(0)); --m[1].id; break;
        case 5: ++m[3].provider; assert(!check(0)); --m[3].provider; break;
        case 6: ++m[0].dev; assert(!check(0)); --m[0].dev; break;
        case 7: assert(!auth.check(provider,s,false,m,121,121,names[0],1)); break;
        case 8: io.corrupt=true; assert(!auth.read(io,0,1,page,scratch.data(),hash.stream())); break;
        case 9: assert(!auth.publish(provider,s)); break;
        case 10: ++s.xid; assert(!check(0)); --s.xid; break;
        case 11: assert(!auth.read(io,UINT64_MAX,1,page,scratch.data(),hash.stream())); break;
        default: {
            auto indexed = [&](uint64_t b) {
                return auth.readIndexed(io,b,1,page,scratch.data(),hash.stream());
            };
            assert(indexed(0) && page[0]==42);
            const auto calls = io.calls;
            assert(indexed(31) && page[0]==0 && io.calls==calls);
            if (mode==12) {
                scratch[7]^=1;
                assert(!indexed(0) && io.calls==calls);
            } else if (mode==13) {
                auth.revoke();
                assert(!indexed(0) && io.calls==calls);
            } else {
                assert(indexed(32) && io.calls==calls+2);
                io.corrupt=true;
                assert(!indexed(0) && io.calls==calls+4);
            }
            break;
        }
        }
        assert(!request() && !check(0) && !check(2));
        assert(!auth.open(index,sizeof(index),digest,pin,s.container,5,s.xid,hash.stream()));
        assert(!auth.read(io,0,1,page,scratch.data(),hash.stream()));
    }
}
