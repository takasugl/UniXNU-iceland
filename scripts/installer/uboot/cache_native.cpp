// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synchronous C ABI for CacheStage. The caller retains the immutable index
// and the callback until close. There is no device or loader selection here.
#include <cstdlib>
#include <new>
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/evp.h>
#endif
#include "IcelandVolumeStage.h"

namespace {
using namespace iceland_stage;
static_assert(sizeof(size_t)==8 && page==4096 && chunk==131072 && batchLimit==1024);

struct Digest {
#if defined(__APPLE__)
    CC_SHA512_CTX state{};
#else
    EVP_MD_CTX *state=EVP_MD_CTX_new();
    ~Digest() { EVP_MD_CTX_free(state); }
#endif
    static bool begin(void *ctx) {
        auto &d=*static_cast<Digest *>(ctx);
#if defined(__APPLE__)
        return CC_SHA384_Init(&d.state)==1;
#else
        return d.state && EVP_DigestInit_ex(d.state,EVP_sha384(),nullptr)==1;
#endif
    }
    static bool update(void *ctx, const uint8_t *data, size_t count) {
        if (!data || !count || count>chunk) return false;
        auto &d=*static_cast<Digest *>(ctx);
#if defined(__APPLE__)
        return CC_SHA384_Update(&d.state,data,static_cast<CC_LONG>(count))==1;
#else
        return EVP_DigestUpdate(d.state,data,count)==1;
#endif
    }
    static bool finish(void *ctx, uint8_t *out) {
        auto &d=*static_cast<Digest *>(ctx);
#if defined(__APPLE__)
        return CC_SHA384_Final(out,&d.state)==1;
#else
        unsigned n=0;
        return EVP_DigestFinal_ex(d.state,out,&n)==1 && n==48;
#endif
    }
    iceland_volume::Sha384Stream stream() { return {this,begin,update,finish}; }
};

// The result byte starts at zero. Exceptions and callback failures must be
// distinguishable from a verified negative mount/detach response.
enum Op : uint32_t { Guard=1, Mounted, Detached, Read, Write, VerifyZero, RepairZero, Sync };
using Callback=void (*)(uint32_t,uint64_t,uint64_t,void *,const void *,uint8_t *);
struct IO {
    Callback callback=nullptr;
    bool failed=false;
    bool call(Op op, uint64_t pos=0, uint64_t length=0, void *out=nullptr, const void *src=nullptr) {
        if (failed) return false;
        uint8_t result=0;
        callback(op,pos,length,out,src,&result);
        if (result==1) return true;
        if (result!=2 || (op!=Mounted && op!=Detached)) failed=true;
        return false;
    }
    bool guard() { return call(Guard); }
    bool cacheMounted() { return call(Mounted); }
    bool cacheDetached() { return call(Detached); }
    bool read(uint64_t at,size_t n,uint8_t *out) { return call(Read,at,n,out); }
    bool write(uint64_t at,size_t n,const uint8_t *data) { return call(Write,at,n,nullptr,data); }
    bool zero(uint64_t at,uint64_t n,bool repair) { return call(repair?RepairZero:VerifyZero,at,n); }
    bool sync() { return call(Sync); }
};

struct Session {
    Digest sha{};
    CacheStage stage{};
    IO io{};
    uint8_t scratch[chunk];
};
void destroy(Session *s) {
    if (s) {
        s->~Session();
        std::free(s);
    }
}
} // namespace

extern "C" {
uint32_t iceland_cache_abi() { return 1; }

// Pins are index SHA-384, map SHA-384 and UUID bytes, in that order.
void *iceland_cache_open(const uint8_t *index,size_t length,const uint8_t *pins,size_t size,
                         uint64_t generation,uint64_t xid,Callback callback) {
    if (!index || !pins || size!=112 || !callback) return nullptr;
    uint8_t digest[48], map[48], uuid[16];
    memcpy(digest,pins,48);
    memcpy(map,pins+48,48);
    memcpy(uuid,pins+96,16);
    void *memory=std::malloc(sizeof(Session));
    if (!memory) return nullptr;
    auto *s=new (memory) Session;
    if (!s->stage.open(index,length,digest,map,uuid,generation,xid,s->sha.stream())) {
        destroy(s);
        return nullptr;
    }
    s->io.callback=callback;
    return s;
}

int iceland_cache_step(void *handle,uint32_t command,size_t first,size_t count,
                       const uint8_t *data,size_t size) {
    auto *s=static_cast<Session *>(handle);
    if (!s || s->io.failed) return 0;
    bool ok=false;
    if (command==1 && data && count && count<=batchLimit && size<=count*chunk)
        ok=s->stage.put(s->io,first,count,data,size);
    else if (!first && !count) {
        if (command==2 && data && size==page) ok=s->stage.seal(s->io,data,s->scratch);
        if (command==3 && data && size==page) ok=s->stage.finish(s->io,data,s->scratch);
        if (command==4 && !data && !size) ok=s->stage.check(s->io,s->scratch);
    }
    if (!ok) s->io.failed=true;
    return !s->io.failed;
}

void iceland_cache_close(void *handle) { destroy(static_cast<Session *>(handle)); }
}
