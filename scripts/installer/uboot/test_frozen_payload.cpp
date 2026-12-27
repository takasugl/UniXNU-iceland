// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include "test_sha384.h"
#include "IcelandFrozenPayload.h"
#include "SeedDisk.h"
#ifdef NDEBUG
#error "Payload checks require assertions"
#endif
extern "C" bool test_keep_packed(const void *, size_t, size_t);

// Use the same sparse importer and persistent identity as NativeRamBlock.
// Expanding the outer transport would incorrectly install proof bytes as data.
static void checkSeed(const uint8_t *p, size_t bytes) {
    uint64_t count=0, size=0, index=0;
    uint8_t *page=nullptr;
    assert(seedCountNonzero(p,bytes,&count) && count>0);
    uint8_t seed[32];
    memcpy(seed,p+48,sizeof(seed));
    assert(iceland_system::emptySeed(seed,sizeof(seed)));
    assert(ramPackedLayout(seed,sizeof(seed),&size) && size==iceland_system::kPages*4096);
    assert(seedCountNonzero(seed,sizeof(seed),&count) && !count);
    SeedDisk disk{};
    disk.index=&index;
    disk.page=&page;
    disk.bytes=size;
    struct NoPages { uint8_t *allocate() { assert(false); return nullptr; } } ops;
    assert(seedImportSparse(disk,seed,sizeof(seed),ops) && !disk.count && !disk.resident);
    std::vector<uint8_t> input;
    uint8_t id[32]{};
    seedIdentity(disk,input,[](auto &v) { v.clear(); },
        [](auto &v,const uint8_t *buf,size_t n) { v.insert(v.end(),buf,buf+n); },
        [](auto &v,uint8_t *digest) {
            assert(v.size()==17);
#ifdef __APPLE__
            assert(CC_SHA256(v.data(),static_cast<CC_LONG>(v.size()),digest)==digest);
#else
            unsigned length=0;
            assert(EVP_Digest(v.data(),v.size(),digest,&length,EVP_sha256(),nullptr)==1 && length==32);
#endif
        },id);
    assert(!memcmp(id,iceland_system::kIdentity,sizeof(id)));
}

int main() {
    uint64_t sizes[2];
    uint8_t a[48], b[48];
    assert(fread(sizes,1,sizeof(sizes),stdin)==sizeof(sizes));
    assert(fread(a,1,48,stdin)==48 && fread(b,1,48,stdin)==48);
    const size_t map=sizes[0], index=sizes[1];
    assert(map>=272 && map<=240+(32u<<20) && index>=224 && index<=137171160);
    const size_t n=map+index, bytes=iceland_frozen::transportSize(n);
    std::vector<uint8_t> payload(bytes+1), out(n+2,0x33);
    auto p=payload.data();
    auto dst=out.data()+1;
    assert(fread(p,1,bytes,stdin)==bytes && getchar()==EOF);
    const auto layout = [&](const void *src, size_t length) {
        return test_keep_packed(src,length,iceland_system::kPages*4096);
    };
    Hash hash;
    const auto load = [&](size_t length) {
        return iceland_frozen::copyProof(p,length,dst,map,index,a,b,hash.stream());
    };
    assert(layout(p,bytes) && layout(p+48,32));
    assert(!layout(p+48,32+n)); // Former trailing-bytes format.
    assert(!layout(p,bytes-1) && !layout(p,bytes+1));
    assert(load(bytes) && !memcmp(dst,p+80,n));
    checkSeed(p,bytes);
    assert(!load(bytes-1) && !load(bytes+1));
    assert(!iceland_frozen::copyProof(p,bytes,p+80,map,index,a,b,hash.stream()));
    for (size_t offset : {0,8,12,16,24,32,40,48,56,60,64,72}) {
        p[offset]^=1;
        assert(!load(bytes));
        p[offset]^=1;
    }
    if (bytes>80+n) {
        p[bytes-1]^=1;
        assert(layout(p,bytes) && !load(bytes));
        p[bytes-1]^=1;
    }
    for (size_t offset : {size_t(80),79+map,80+map,79+n}) {
        p[offset]^=1;
        memset(dst,0x33,n);
        assert(layout(p,bytes) && !load(bytes) && iceland_system::zeros(dst,n));
        p[offset]^=1;
    }
    hash.fail=hash.calls+1;
    assert(!load(bytes) && iceland_system::zeros(dst,n));
    assert(load(bytes));
    memset(p,0,bytes); // Loader storage may disappear immediately after import.
    assert(out.front()==0x33 && out.back()==0x33);
    auto stream=hash.stream();
    iceland_audit::Pinned first{stream,a}, second{stream,b};
    assert(iceland_audit::Pinned::match(&first,dst,map));
    assert(iceland_audit::Pinned::match(&second,dst+map,index));
}
