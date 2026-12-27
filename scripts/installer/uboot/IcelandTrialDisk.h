// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "IcelandLiveView.h"
#include "IcelandPageDelta.h"

// Serialized 512-byte logical I/O. No store writer, bitmap mutation or
// durable flush. One shared checkpoint stream per container. The caller
// supplies a verified immutable lower, independent scratch and a live role
// decision. Recheck the session on *every* request, even a delta hit.
// Only the observed descriptor order is supported. Reject other writers.
namespace iceland_volume {
template<class Rows> class TrialStorage {
    static constexpr uint64_t sectors = 78381056ULL*8;
    static constexpr size_t scratch = kLiveScratch+4096;
    VolumeMap map_{};
    Rows delta_{};
    LiveView<TrialStorage> view_{map_,*this};
    Snapshot current_{};
    using Run = size_t (*)(void *, uint64_t, uint32_t, void *);
    ReadPage lower_ = nullptr;
    Run run_ = nullptr;
    void *context_ = nullptr;
    uint8_t *work_ = nullptr;
    size_t size_ = 0;
    bool failed_ = false, active_ = false, shared_ = false, vm_ = false;

    friend class LiveView<TrialStorage>;
    bool read(uint64_t p, uint8_t *out, bool staged) {
        const uint8_t *data;
        if (failed_ || !delta_.lookup(p,staged,data)) return false;
        if (data) {
            memcpy(out,data,4096);
            return true;
        }
        return lower_(context_,p,out) && !failed_;
    }
    // Do not re-read and hash a full 128 KiB chunk for every 4 KiB
    // page. Split at delta hits, retaining the lower's sparse-hole rules.
    bool readFull(uint64_t p, uint32_t n, uint8_t *dst) {
        uint32_t first = 0;
        for (uint32_t i=0; i<=n; ++i) {
            const uint8_t *data = nullptr;
            if (i < n && !delta_.lookup(p+i,true,data)) return retire();
            if (i < n && !data) continue;
            if (i > first && (run_(context_,p+first,i-first,dst+first*4096) != (i-first)*4096 ||
                              failed_)) return retire();
            if (data) memcpy(dst+i*4096,data,4096);
            first = i+1;
        }
        return true;
    }
    bool stage(uint64_t p, const uint8_t *in) { return delta_.stage(p,in); }
    bool sync() const { return !failed_; } // Only an ordering point in RAM.
    static bool separate(const void *a, size_t n, const void *b, size_t m) {
        const auto x = reinterpret_cast<uintptr_t>(a), y = reinterpret_cast<uintptr_t>(b);
        return x && y && n <= UINTPTR_MAX-x && m <= UINTPTR_MAX-y && (x+n <= y || y+m <= x);
    }
    bool advance() {
        Snapshot next{};
        if (!view_.finish(next) || !delta_.commit()) return retire();
        current_ = next;
        active_ = false;
        return true;
    }

public:
    constexpr TrialStorage() = default;
    TrialStorage(const TrialStorage &) = delete;
    TrialStorage &operator=(const TrialStorage &) = delete;
    static constexpr size_t bytesFor(uint32_t rows) {
        return rows && rows <= 65536 ? scratch+Rows::bytesFor(rows) : 0;
    }
    bool retire() {
        failed_ = true;
        delta_.abort();
        return false;
    }
    bool attach(const VolumeMap &m, const Snapshot &s, ReadPage lower, void *context,
                void *memory, size_t size, uint32_t rows, Run run = nullptr) {
        if (failed_ || lower_ || !m.valid() || !transition::shape(s) || !lower ||
            !bytesFor(rows) || size != bytesFor(rows) || !separate(memory,size,this,sizeof(*this)) ||
            !delta_.init(static_cast<uint8_t *>(memory)+scratch,size-scratch,rows)) return retire();
        map_ = m;
        current_ = s;
        lower_ = lower;
        run_ = run;
        context_ = context;
        work_ = static_cast<uint8_t *>(memory);
        size_ = size;
        return true;
    }
    // 1/3: strict replay of a closed Data or VM trace. 0: shared live
    // container, initially Data only. Never downgrade a shared session.
    bool select(unsigned slot) {
        if (!lower_ || failed_ || active_ || (shared_ && slot) ||
            (slot != 0 && slot != 1 && slot != 3)) return retire();
        shared_ = slot == 0;
        const bool ok = delta_.count() ? view_.reopen(current_,slot,work_,kLiveScratch) :
            shared_ ? view_.openShared(current_,work_,kLiveScratch) :
                      view_.open(current_,slot,work_,kLiveScratch);
        if (!ok || (vm_ && !view_.allowVM())) return retire();
        active_ = true;
        return true;
    }
    bool allowVM() {
        if (failed_ || !shared_ || (!vm_ && active_ && !view_.allowVM())) return retire();
        vm_ = true;
        return true;
    }
    bool transfer(uint64_t sector, uint64_t count, bool write, void *buffer) {
        if (failed_ || !lower_ || !count || count > 256 || sector >= sectors || count > sectors-sector ||
            !separate(buffer,count*512,work_,size_) || !separate(buffer,count*512,this,sizeof(*this)))
            return retire();
        const auto first = sector/8, last = (sector+count-1)/8;
        if (write && (first < checkpoint::mainPage || !map_.permitsWrite(first,last-first+1) ||
                      (!active_ && (!shared_ || !select(0))))) return retire();
        auto *bytes = static_cast<uint8_t *>(buffer);
        if (!write && run_ && !(sector%8) && !(count%8))
            return readFull(first,uint32_t(count/8),bytes);
        auto *tmp = work_+kLiveScratch;
        while (count) {
            const uint64_t p = sector/8, off = sector%8, n = count < 8-off ? count : 8-off;
            if ((!write || n != 8) && !read(p,tmp,true)) return retire();
            if (write) {
                memcpy(tmp+off*512,bytes,n*512);
                if (!view_.write(p,1,tmp) || (view_.primary() && (n != count || !advance()))) return retire();
            } else memcpy(bytes,tmp+off*512,n*512);
            bytes += n*512;
            sector += n;
            count -= n;
        }
        return true;
    }
    bool barrier() {
        return (!failed_ && lower_ && (!active_ || view_.flush())) || retire();
    }
    // An incomplete suffix is never a candidate for external recovery.
    uint64_t xid() const { return failed_ || active_ ? 0 : current_.xid; }
    size_t count() const { return xid() ? delta_.count() : 0; }
    const uint8_t *records() const { return count() ? delta_.records() : nullptr; }
};
using TrialDisk = TrialStorage<PageDelta>;
using RamTrialDisk = TrialStorage<RamPageDelta>;
} // namespace iceland_volume
