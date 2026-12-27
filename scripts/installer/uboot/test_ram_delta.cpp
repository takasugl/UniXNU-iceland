// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "IcelandTrialDisk.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <map>
#include <vector>
#ifdef NDEBUG
#error "These tests require assertions"
#endif

using namespace iceland_volume;
using Page = std::array<uint8_t,4096>;
constexpr auto first = checkpoint::mainPage;

static void exercise(bool corrupt) {
    RamPageDelta rows;
    constexpr size_t n = 6, bytes = RamPageDelta::bytesFor(n);
    std::vector<uint8_t> pool(bytes+2,0xcd);
    assert(rows.init(pool.data()+1,bytes,n));
    auto put = [&](unsigned p, uint8_t value) {
        Page data;
        data.fill(value);
        return rows.stage(first+p,data.data());
    };
    auto check = [&](unsigned p, bool staged, uint8_t expected) {
        Page data;
        data.fill(expected);
        auto src = rows.find(first+p,staged);
        assert(src && !memcmp(src,data.data(),4096));
    };
    assert(put(1,1) && put(2,2) && rows.commit());
    const auto *old = rows.find(first+1,false);
    assert(put(1,3) && put(3,4) && put(2,5) && put(4,6));
    if (corrupt) {
        // Break the final journal entry. A failed commit cannot publish even
        // the first older page or repair a corrupt slot via compaction.
        size_t bad = SIZE_MAX;
        memcpy(pool.data()+1+n*4104+(n-1)*sizeof(size_t),&bad,sizeof(bad));
        auto before = pool;
        assert(!rows.commit() && pool==before && !rows.abort() && !put(1,8));
        return;
    }
    assert(rows.count()==n && !rows.records());
    for (unsigned i=0;i<20000;++i) assert(put(1,uint8_t(i)));
    check(1,false,1);
    check(1,true,uint8_t(19999));
    assert(rows.abort() && rows.count()==2 && rows.find(first+1,true)==old);
    assert(!rows.find(first+3,true) && !rows.find(first+4,true));
    assert(put(1,3) && put(3,4) && put(2,5) && put(4,6));
    assert(rows.commit() && rows.count()==4 && !rows.records());
    for (unsigned p=1;p<=4;++p) check(p,false,p==2?5:p==3?4:uint8_t(p+2));
    for (unsigned i=0;i<2048;++i) {
        assert(put(2,uint8_t(i)) && put(1,0x73) && put(2,uint8_t(i+1)));
        assert(rows.commit() && rows.count()==4);
        check(2,false,uint8_t(i+1));
    }
    assert(put(1,0x42) && put(5,0x12) && !put(6,0x45) && !rows.commit());
    assert(rows.abort() && rows.count()==4 && !rows.find(first+5,true));
    check(1,true,0x73);
    assert(pool.front()==0xcd && pool.back()==0xcd);
}

// Force linear probing past the end of the table. Compact back through
// previously committed slots while several new entries collide with them.
static void collisions() {
    constexpr unsigned limit = 64, keys = 32;
    std::vector<uint8_t> pool(RamPageDelta::bytesFor(limit));
    RamPageDelta rows;
    assert(rows.init(pool.data(),pool.size(),limit));
    std::array<uint64_t,keys> pages{};
    std::array<unsigned,keys> saved{};
    unsigned n = 0;
    for (uint64_t p=first; n<keys; ++p) {
        uint32_t h = uint32_t(p ^ (p >> 16)) * 0x9e3779b1u;
        if ((h ^ (h >> 16)) % (2*limit)==2*limit-1) pages[n++]=p;
    }
    unsigned state = 7;
    auto random = [&] { state = state*1664525u+1013904223u; return state >> 12; };
    for (unsigned batch=0; batch<512; ++batch) {
        auto staged = saved;
        Page data;
        for (unsigned i=0; i<64; ++i) {
            const unsigned k = random() % (batch<keys ? batch+1 : keys);
            staged[k] = random()%255+1;
            data.fill(uint8_t(staged[k]));
            assert(rows.stage(pages[k],data.data()));
        }
        auto check = [&](const auto &expect, bool pending) {
            unsigned used = 0;
            for (unsigned k=0; k<keys; ++k) {
                const auto *src = rows.find(pages[k],pending);
                if (!expect[k]) assert(!src);
                else {
                    data.fill(uint8_t(expect[k]));
                    assert(src && !memcmp(src,data.data(),4096));
                    ++used;
                }
            }
            return used;
        };
        check(saved,false);
        check(staged,true);
        if (random()%3) { assert(rows.commit()); saved=staged; }
        else assert(rows.abort());
        assert(rows.count()==check(saved,false) && rows.count()==check(saved,true));
    }
}

static bool lower(void *ctx, uint64_t p, uint8_t *out) {
    const auto &base = *static_cast<const std::map<uint64_t,Page> *>(ctx);
    if (base.count(p)) memcpy(out,base.at(p).data(),4096);
    else memset(out,0,4096);
    return true;
}
static void next(uint64_t &p, Page &data) {
    assert(fread(&p,8,1,stdin) && fread(data.data(),4096,1,stdin));
}

int main(int argc, char **argv) {
    assert(argc==2);
    auto is = [&](const char *s) { return !strcmp(argv[1],s); };
    if (is("pages") || is("corrupt")) { exercise(is("corrupt")); return 0; }
    if (is("collisions")) { collisions(); return 0; }
    uint8_t raw[272], scratch[kCheckpointScratch];
    assert(fread(raw,sizeof(raw),1,stdin));
    VolumeMap m;
    auto exact = [](void *p,const uint8_t *v,size_t n){ return p==v && n==272; };
    assert(m.load(raw,sizeof(raw),exact,raw));
    std::map<uint64_t,Page> base;
    uint64_t p;
    Page data{}, out{};
    for (unsigned i=0;i<103;++i) { next(p,data); base[p]=data; }
    Snapshot s{};
    assert(checkpointMatches(m,lower,&base,scratch,sizeof(scratch),nullptr,&s));
    RamTrialDisk disk;
    const unsigned limit = is("full") ? 13 : 14;
    std::vector<uint8_t> pool(RamTrialDisk::bytesFor(limit));
    assert(disk.attach(m,s,lower,&base,pool.data(),pool.size(),limit) && disk.select(0));
    const uint64_t target = (first+500)*8;
    auto rejected = [&] {
        assert(!disk.xid() && !disk.records() && !disk.count() && !disk.barrier());
        assert(!disk.transfer(target,8,false,out.data()));
    };
    for (unsigned pass=0; pass<2; ++pass) {
        if (pass && !is("vm-denied")) assert(disk.allowVM());
        for (unsigned j=0;j<20000;++j) {
            memset(data.data(),uint8_t(j+pass),512);
            assert(disk.transfer(target+(j%8),1,true,data.data()));
        }
        assert(disk.barrier() && disk.transfer(target,8,false,out.data()));
        for (unsigned i=0;i<4096;++i) assert(out[i]==uint8_t(19992+i/512+pass));
        if (is("system")) {
            assert(!disk.transfer((first+200)*8,8,true,data.data()));
            rejected();
            return 0;
        }
        for (unsigned j=0;j<6;++j) {
            next(p,data);
            assert((j==5)==(p==first));
            if (pass && j==5 && is("torn")) data[0]^=1;
            if (!disk.transfer(p*8,8,true,data.data())) {
                assert(pass && ((j==5 && (is("torn") || is("full"))) || (j==4 && is("vm-denied"))));
                rejected();
                return 0;
            }
            assert(disk.transfer(p*8,8,false,out.data()) && data==out && disk.barrier());
        }
        assert(disk.xid()==s.xid+pass+1 && !disk.records() && disk.count()==(pass ? 12 : 7));
    }
    assert(is("valid") && getchar()==EOF && !ferror(stdin));
}
