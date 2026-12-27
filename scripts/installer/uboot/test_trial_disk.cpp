// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <array>
#include <cassert>
#include <cstdio>
#include <map>
#include <vector>
#include "IcelandTrialDisk.h"
#ifdef NDEBUG
#error "Require assertions"
#endif
using namespace iceland_volume;
using Block = std::array<uint8_t,4096>;
static std::map<uint64_t,Block> pages;
static bool bad;
static bool lower(void *, uint64_t p, uint8_t *out) {
    if (bad) return false;
    if (pages.count(p)) memcpy(out,pages.at(p).data(),4096);
    else memset(out,0,4096);
    return true;
}
static unsigned calls;
static size_t bulk(void *ctx, uint64_t p, uint32_t n, void *out) {
    ++calls;
    assert(n && n<=32);
    for (uint32_t j=0;j<n;++j)
        if (!lower(ctx,p+j,static_cast<uint8_t *>(out)+4096*j)) return 0;
    return n*4096;
}
static TrialDisk d{};
int main(int argc, char **argv) {
    assert(argc == 2);
    auto mode = [&](const char *m){return !strcmp(argv[1],m);};
    uint32_t bytes, n;
    assert(fread(&bytes,4,1,stdin) && fread(&n,4,1,stdin) && bytes==272 && n==103);
    std::vector<uint8_t> raw(bytes);
    assert(fread(raw.data(),bytes,1,stdin));
    VolumeMap m;
    auto exact = [](void *p,const uint8_t *b,size_t len){return p==b && len==272;};
    assert(m.load(raw.data(),bytes,exact,raw.data()));
    while (n--) {
        uint64_t p;
        assert(fread(&p,8,1,stdin) && fread(pages[p].data(),4096,1,stdin));
    }
    Snapshot s{};
    uint8_t work[kCheckpointScratch];
    assert(checkpointMatches(m,lower,nullptr,work,sizeof(work),nullptr,&s));
    constexpr auto main = checkpoint::mainPage;
    constexpr auto sector = (main+500)*8;
    Block data{}, test{};
    data.fill(0x75);
    std::vector<uint8_t> pool(TrialDisk::bytesFor(3));
    assert(d.attach(m,s,lower,nullptr,pool.data(),pool.size(),3,bulk));
    assert(d.transfer(0,8,false,test.data()) && test==Block{} && d.barrier());
    if (!mode("early")) assert(d.select(0));
    auto write = [&](uint64_t start,uint64_t count) {return d.transfer(start,count,true,data.data());};
    if (mode("partial") || mode("rewrite")) {
        assert(write(sector+7,2) && d.barrier());
        assert(!d.records() && !d.count() && !d.xid());
        if (mode("rewrite")) { data.fill(0xae); assert(write(sector+7,1)); }
        assert(d.transfer(sector,8,false,test.data()));
        for (unsigned i=0; i<4096; ++i) assert(test[i]==(i<3584 ? 0 : data[0]));
        assert(d.transfer(sector+8,8,false,test.data()));
        for (unsigned i=0; i<4096; ++i) assert(test[i]==(i<512 ? 0x75 : 0));
        assert(d.allowVM() && d.barrier());
        return 0;
    }
    if (mode("bulk") || mode("bulk-error")) {
        std::vector<uint8_t> buf(32*4096, 0xfe);
        calls=0;
        assert(d.transfer(sector,256,false,buf.data()) && calls==1);
        for (auto c : buf) assert(!c);
        assert(write(sector+80,8));
        bad=mode("bulk-error");
        calls=0;
        if (!bad) {
            assert(d.transfer(sector,256,false,buf.data()) && calls==2);
            for (unsigned i=0; i<buf.size(); ++i) assert(buf[i]==(i/4096==10 ? 0x75 : 0));
            assert(d.barrier());
            return 0;
        }
        assert(!d.transfer(sector,256,false,buf.data()));
        bad=false;
    } else if (mode("old-metadata")) assert(!write(s.slots[3].page*8,8));
    else if (mode("live-omap")) assert(!write(s.omap*8,1));
    else if (mode("early")) assert(!write(sector,8));
    else if (mode("system")) assert(!write((main+200)*8,1));
    else if (mode("preboot")) assert(!write((main+220)*8,1));
    else if (mode("isc")) assert(!write(main*8-1,2));
    else if (mode("gpt")) assert(!write(0,8));
    else if (mode("span")) assert(!write((main+200)*8-1,2));
    else if (mode("end")) assert(!write((main+checkpoint::blocks)*8-1,2));
    else if (mode("wrap")) assert(!write(UINT64_MAX,2));
    else if (mode("zero")) assert(!write(sector,0));
    else if (mode("large")) assert(!write(sector,257));
    else if (mode("exhaust")) assert(write(sector,8) && write(sector,8) && !write(sector+7,2));
    else if (mode("lower")) { bad=true; assert(!write(sector,1)); bad=false; }
    else if (mode("abort")) { assert(write(sector,8)); d.retire(); }
    else if (mode("torn")) assert(!write(main*8,1));
    else if (mode("alias")) assert(!d.transfer(sector,8,false,pool.data()));
    else { assert(mode("duplicate")); assert(!d.select(0)); }
    assert(!d.barrier() && !d.transfer(0,8,false,test.data()) && !write(sector,1));
    assert(!d.records() && !d.xid() && !d.count());
}
