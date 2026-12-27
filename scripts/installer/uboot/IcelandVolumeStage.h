// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Transfer engine for a newly acquired OPD2513 unified target. No GPT,
// partition acquisition or device paths. Never use to update an existing
// installation. Caller authenticates the independent pins and both signed
// inputs, holds an exclusive unmounted target and immutable buffers, and
// checks authorization, backup, identity, geometry and power before entry.
// IO offsets are partition-relative bytes. zero(...,false) must ONLY verify.
// IO must perform exact transfers, fail on any error, and serialize requests.
#include "IcelandFrozenStore.h"

namespace iceland_stage {
constexpr size_t page=4096, chunk=32*page;
constexpr uint64_t end=(2393ull+78381056)*page;
constexpr size_t batchLimit=1024;

class Stage {
    const uint8_t *rows_=nullptr;
    size_t count_=0;
    iceland_volume::Sha384Stream sha_{};

    uint64_t at(size_t i) const {
        uint64_t n=0;
        for (unsigned k=0;k<8;++k) n|=uint64_t(rows_[56*i+k])<<(8*k);
        return n*chunk;
    }
    size_t size(size_t i) const {
        const auto left=end-at(i);
        return left<chunk ? size_t(left) : chunk;
    }
    bool valid(size_t i, const uint8_t *p) const {
        uint8_t digest[48];
        return sha_.begin(sha_.ctx) && sha_.update(sha_.ctx,p,size(i)) &&
               sha_.finish(sha_.ctx,digest) && !memcmp(rows_+56*i+8,digest,48);
    }
    template<class IO>
    static bool clear(IO &io) {
        uint8_t buf[page], zero[page]{};
        return io.guard() && io.read(0,page,buf) && !memcmp(buf,zero,page);
    }
    template<class IO>
    bool scan(IO &io, const uint8_t *header, uint8_t *buf) const {
        if (!rows_ || !buf || !io.guard()) return false;
        uint64_t next=0;
        for (size_t i=0;i<count_;++i) {
            const auto pos=at(i);
            if (pos>next && !io.zero(next,pos-next,false)) return false;
            if (!io.read(pos,size(i),buf)) return false;
            if (!i && header) {
                uint8_t zero[page]{};
                if (memcmp(buf,zero,page)) return false;
                memcpy(buf,header,page);
            }
            if (!valid(i,buf)) return false;
            next=pos+size(i);
        }
        return (next==end || io.zero(next,end-next,false)) && io.guard();
    }
public:
    bool open(const uint8_t *data, size_t length, const uint8_t (&digest)[48],
              const uint8_t (&map)[48], const uint8_t (&id)[16], uint64_t generation,
              uint64_t xid, const iceland_volume::Sha384Stream &hash) {
        rows_=nullptr;
        count_=0;
        iceland_frozen::Store store{};
        if (!store.load(data,length,digest,map,id,generation,xid,hash)) return false;
        rows_=data+112;
        count_=(length-112)/56;
        sha_=hash;
        return true;
    }
    // Authenticate the entire bounded batch before changing a single byte.
    // An interrupted batch can be sent again while the header stays blank.
    template<class IO>
    bool put(IO &io, size_t i, size_t n, const uint8_t *src, size_t bytes) const {
        if (!rows_ || !src || !n || n>batchLimit || i>=count_ || n>count_-i ||
            bytes!=(n-1)*chunk+size(i+n-1)) return false;
        for (size_t j=0;j<n;++j)
            if (!valid(i+j,src+j*chunk)) return false;
        if (!clear(io)) return false;
        for (size_t j=0;j<n;++j) {
            const auto skip=i+j ? 0 : page;
            if (!io.write(at(i+j)+skip,size(i+j)-skip,src+j*chunk+skip)) return false;
        }
        return io.sync() && clear(io);
    }
    // header is one full page and buf is an independent chunk of scratch.
    // Withhold the activation page across every failure up to the last write.
    // An ambiguous final write/sync needs a fresh complete check, never put().
    template<class IO>
    bool finish(IO &io, const uint8_t *header, uint8_t *buf) const {
        if (!rows_ || !header || !buf || !clear(io) || !io.read(0,chunk,buf)) return false;
        memcpy(buf,header,page);
        if (!valid(0,buf)) return false;
        uint64_t next=0;
        for (size_t i=0;i<count_;++i) {
            const auto pos=at(i);
            if (pos>next && !io.zero(next,pos-next,true)) return false;
            next=pos+size(i);
        }
        return (next==end || io.zero(next,end-next,true)) && io.sync() &&
               scan(io,header,buf) && clear(io) && io.write(0,page,header) &&
               io.sync() && io.guard() && io.read(0,chunk,buf) && valid(0,buf);
    }
    template<class IO>
    bool check(IO &io,uint8_t *buf) const { return scan(io,nullptr,buf); }
};
} // namespace iceland_stage
