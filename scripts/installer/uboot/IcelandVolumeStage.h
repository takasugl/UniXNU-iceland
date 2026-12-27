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
    friend class CacheStage;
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

// Optional scratch on a newly acquired target only. The whole interval
// must fall in physical ICESTR01 gaps. The caller retains exclusive ownership
// across unmount, and owns the authenticated immutable index and buffers.
// Neither a zero header nor an index gap establishes ownership of bytes.
constexpr uint64_t cacheBegin=64ull<<30, cacheEnd=128ull<<30;
static_assert(!(cacheBegin%chunk) && !(cacheEnd%chunk) && chunk<=cacheBegin &&
              cacheBegin<cacheEnd && cacheEnd<end);

class CacheStage {
    enum class State { Fresh, Receiving, Sealed, Done, Failed };
    Stage stage_{};
    State state_=State::Fresh;
    size_t next_=0;
    const void *owner_=nullptr;
    uint8_t pin_[48]{};

    bool fail() { state_=State::Failed; return false; }
    static bool normal(uint64_t off, uint64_t n) {
        return n && off<end && n<=end-off && !(off%page) && !(n%page) &&
               (off+n<=cacheBegin || off>=cacheEnd);
    }
    static bool apart(const void *a,size_t n,const void *b,size_t m) {
        const auto x=reinterpret_cast<uintptr_t>(a), y=reinterpret_cast<uintptr_t>(b);
        return x && y && n<=UINTPTR_MAX-x && m<=UINTPTR_MAX-y && (x+n<=y || y+m<=x);
    }
    bool independent(const void *p,size_t n) const {
        return apart(p,n,this,sizeof(*this)) && apart(p,n,stage_.rows_-112,112+56*stage_.count_);
    }
    bool intact() const {
        const auto &h=stage_.sha_;
        const uint8_t *p=stage_.rows_-112;
        if (!h.begin(h.ctx)) return false;
        for (size_t n=112+56*stage_.count_; n;) {
            size_t take=n<chunk?n:chunk;
            if (!h.update(h.ctx,p,take)) return false;
            p+=take;
            n-=take;
        }
        uint8_t actual[48];
        return h.finish(h.ctx,actual) && !memcmp(pin_,actual,48);
    }

    // guard() rechecks the authorized target, power and exclusive session.
    // Independently establish the expected mount and loop state. Unknown
    // (neither predicate) and contradictory results both fail closed.
    template<class IO> struct Gate {
        IO &io;
        bool mounted;
        bool mode() const {
            return io.cacheMounted()==mounted && io.cacheDetached()==!mounted;
        }
        bool guard() const { return io.guard() && mode(); }
        bool read(uint64_t off,size_t n,uint8_t *out) {
            return normal(off,n) && io.read(off,n,out);
        }
        bool write(uint64_t off,size_t n,const uint8_t *src) {
            if (!normal(off,n)) return false;
            if (mounted) return off>=page && mode() && io.write(off,n,src);
            return !off && n==page && guard() && io.write(off,n,src);
        }
        bool zero(uint64_t off,uint64_t n,bool repair) {
            return !mounted && off>=chunk && off<end && n && n<=end-off &&
                   !(off%chunk) && !(n%page) && guard() && io.zero(off,n,repair);
        }
        bool sync() { return mode() && io.sync(); }
    };

    // Before reclamation, validate every signed row but do not inspect the
    // gaps. The original Stage scan always checks gaps at final publication.
    template<class IO>
    bool signedRows(Gate<IO> &gate,const uint8_t *header,uint8_t *buf) const {
        if (!gate.guard()) return false;
        for (size_t i=0;i<stage_.count_;++i) {
            if (!gate.read(stage_.at(i),stage_.size(i),buf)) return false;
            if (!i) {
                uint8_t zero[page]{};
                if (memcmp(buf,zero,page)) return false;
                memcpy(buf,header,page);
            }
            if (!stage_.valid(i,buf)) return false;
        }
        return gate.guard();
    }

    template<class IO>
    bool complete(Gate<IO> &gate,const uint8_t *header,uint8_t *buf) const {
        uint8_t zero[page]{};
        return owner_==&gate.io && next_==stage_.count_ && independent(header,page) &&
               independent(buf,chunk) && apart(header,page,buf,chunk) && memcmp(header,zero,page) &&
               intact() && Stage::clear(gate) && signedRows(gate,header,buf) && intact();
    }
public:
    CacheStage()=default;
    CacheStage(const CacheStage &)=delete;
    CacheStage &operator=(const CacheStage &)=delete;

    bool open(const uint8_t *data, size_t length, const uint8_t (&digest)[48],
              const uint8_t (&map)[48], const uint8_t (&id)[16], uint64_t generation,
              uint64_t xid, const iceland_volume::Sha384Stream &hash) {
        if (state_!=State::Fresh || !apart(data,length,this,sizeof(*this)) ||
            !stage_.open(data,length,digest,map,id,generation,xid,hash)) return fail();
        for (size_t i=0;i<stage_.count_;++i)
            if (!normal(stage_.at(i),stage_.size(i))) return fail();
        memcpy(pin_,digest,sizeof(pin_));
        state_=State::Receiving;
        return true;
    }
    // Each fresh session must receive the full stream, in order. A failed
    // session is never reused, including after an ambiguous header write.
    template<class IO>
    bool put(IO &io,size_t i,size_t n,const uint8_t *src,size_t bytes) {
        Gate<IO> gate{io,true};
        if (state_!=State::Receiving || i!=next_ || (owner_ && owner_!=&io) ||
            !independent(src,bytes) || !stage_.put(gate,i,n,src,bytes)) return fail();
        owner_=&io;
        next_+=n;
        return true;
    }
    // Read back all rows, including the withheld header substitution.
    // Never touch gaps (the source is still mounted in one of them).
    template<class IO>
    bool seal(IO &io,const uint8_t *header,uint8_t *buf) {
        Gate<IO> gate{io,true};
        if (state_!=State::Receiving || !complete(gate,header,buf)) return fail();
        state_=State::Sealed;
        return true;
    }
    // The caller has now closed the source, unmounted it and detached
    // the loop. Recheck all rows on the same target before reclaiming gaps.
    template<class IO>
    bool finish(IO &io,const uint8_t *header,uint8_t *buf) {
        Gate<IO> gate{io,false};
        if (state_!=State::Sealed || !complete(gate,header,buf) ||
            !stage_.finish(gate,header,buf)) return fail();
        state_=State::Done;
        return true;
    }
    template<class IO>
    bool check(IO &io,uint8_t *buf) {
        Gate<IO> gate{io,false};
        if (!((state_==State::Receiving && !next_) || state_==State::Done) ||
            (owner_ && owner_!=&io) || !independent(buf,chunk) || !intact() ||
            !stage_.check(gate,buf)) return fail();
        owner_=&io;
        state_=State::Done;
        return true;
    }
};
} // namespace iceland_stage
