// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "IcelandTransition.h"

// Serialized, single-use logical COW view. The caller owns the authenticated
// immutable lower, immutable range map, separate scratch, and an initially
// empty *private* delta. IO.read(...,true) overlays staged data, false reads
// the lower only. stage and sync must never write to the lower or publish.
// Keep that contract through finish. Rejecting any request discards the trial.
// These checks do not authenticate the delta, establish extent ownership,
// prove crash durability, or authorize device writes or a root mount.
namespace iceland_volume {
// Lab profile of linux-apfs-rw 03187127, one writable volume at a time.
// The descriptor copy is written on commit, block zero on final unmount.
// Save the previous container and all four APSBs in additional scratch.
constexpr size_t kLiveScratch = kCheckpointScratch + 5*4096;
template<class IO> class LiveView {
    enum class State { Fresh, Active, Closed };
    const VolumeMap &map_;
    IO &io_;
    State state_ = State::Fresh;
    Snapshot before_{}, last_{};
    bool mapped_ = false, final_ = false;
    uint64_t descriptor_ = 0;
    uint8_t *nx_ = nullptr;
    uint8_t *ap(unsigned slot) { return nx_+(1+slot)*4096; }
    unsigned slot_ = 0;
    uint8_t *work_ = nullptr;

    static bool base(void *ctx, uint64_t p, uint8_t *out) {
        return static_cast<IO *>(ctx)->read(p, out, false);
    }
    static bool trial(void *ctx, uint64_t p, uint8_t *out) {
        return static_cast<IO *>(ctx)->read(p, out, true);
    }
    // For this intermediate check only, use the NEW descriptor as
    // block zero. Regular reads and finish always use the actual page.
    static bool candidate(void *ctx, uint64_t p, uint8_t *out) {
        auto &v = *static_cast<LiveView *>(ctx);
        return v.io_.read(p == checkpoint::mainPage ? v.descriptor_ : p, out, true);
    }
    bool track(uint64_t p) {
        using namespace checkpoint;
        if (p == mainPage) {
            final_ = true;
            return !mapped_ && last_.xid > before_.xid && io_.read(p, work_, true) &&
                   !memcmp(work_, nx_, 4096);
        }
        if (p < mainPage+desc || p >= mainPage+desc+descriptors) return true;
        const unsigned cursor = u32(nx_+128);
        if (!mapped_) {
            if (p != mainPage+desc+cursor || !io_.read(p, work_, true) ||
                !object(work_, desc+cursor, last_.xid+1, 0x4000000c)) return false;
            mapped_ = true;
            return true;
        }
        if (p != mainPage+desc+(cursor+1)%descriptors) return false;
        descriptor_ = p;
        Snapshot next{};
        if (!checkpointMatches(map_, candidate, this, work_, kCheckpointScratch, nullptr, &next) ||
            next.xid != last_.xid+1 || !io_.read(p, work_, true) ||
            !validContainerAdvance(last_, next, nx_, work_, 4096)) return false;
        memcpy(nx_, work_, 4096);
        for (unsigned i = 0; i < 4; ++i) {
            if ((last_.slots[i].xid != next.slots[i].xid) != (i == slot_) ||
                !io_.read(next.slots[i].page, work_, true) ||
                !validVolumeAdvance(last_, next, i, ap(i), work_, 4096)) return false;
            memcpy(ap(i), work_, 4096);
        }
        last_ = next;
        mapped_ = false;
        return true;
    }
    bool stop() { state_ = State::Closed; return false; }
    bool check(uint64_t p, uint32_t n, const void *data) const {
        constexpr uint64_t end = checkpoint::mainPage+checkpoint::blocks;
        return state_ == State::Active && data && n && n <= 32 &&
               p >= checkpoint::mainPage && p < end && n <= end-p;
    }
    bool pair(uint64_t b, uint64_t a) {
        return io_.read(b, work_, false) && io_.read(a, work_+4096, true);
    }
public:
    LiveView(const VolumeMap &map, IO &io) : map_(map), io_(io) {}
    LiveView(const LiveView &) = delete;
    LiveView &operator=(const LiveView &) = delete;

    bool open(const Snapshot &expected, unsigned slot, void *work, size_t bytes) {
        if (state_ != State::Fresh || bytes < kLiveScratch || (slot != 1 && slot != 3) ||
            !checkpointMatches(map_, base, &io_, work, bytes, nullptr, &before_) ||
            !sameSnapshot(before_, expected) || !transition::shape(before_)) return stop();
        slot_ = slot;
        work_ = static_cast<uint8_t *>(work);
        last_ = before_;
        nx_ = work_ + kCheckpointScratch;
        if (!io_.read(checkpoint::mainPage, nx_, false)) return stop();
        for (unsigned i = 0; i < 4; ++i)
            if (!io_.read(before_.slots[i].page, ap(i), false)) return stop();
        state_ = State::Active;
        return true;
    }
    bool read(uint64_t p, uint32_t n, void *data) {
        if (!check(p,n,data)) return stop();
        auto *dst = static_cast<uint8_t *>(data);
        for (uint32_t i = 0; i < n; ++i)
            if (!io_.read(p+i, dst+4096*i, true)) return stop();
        return true;
    }
    bool write(uint64_t p, uint32_t n, const void *data) {
        if (!check(p,n,data) || !map_.permitsWrite(p,n)) return stop();
        const auto *src = static_cast<const uint8_t *>(data);
        for (uint32_t i = 0; i < n; ++i)
            if (final_ || !io_.stage(p+i, src+4096*i) || !track(p+i)) return stop();
        return true;
    }
    // A filesystem can request multiple flushes before the new primary
    // header reaches disk. Keep all of them private until clean unmount.
    bool flush() {
        return (state_ == State::Active && io_.sync()) || stop();
    }
    bool finish(Snapshot &out) {
        out = {};
        if (!flush()) return false;
        state_ = State::Closed;
        Snapshot old{}, next{};
        if (!final_ || !checkpointMatches(map_, base, &io_, work_, kCheckpointScratch, nullptr, &old) ||
            !sameSnapshot(before_, old) ||
            !checkpointMatches(map_, trial, &io_, work_, kCheckpointScratch, nullptr, &next) ||
            !sameSnapshot(last_, next) || !pair(checkpoint::mainPage, checkpoint::mainPage) ||
            memcmp(nx_, work_+4096, 4096) ||
            !validContainerAdvance(old, next, work_, work_+4096, 4096)) return false;
        for (unsigned i = 0; i < 4; ++i) {
            const auto &a = old.slots[i], &b = next.slots[i];
            if ((a.xid != b.xid) != (i == slot_) || !pair(a.page,b.page) ||
                memcmp(ap(i), work_+4096, 4096) || !validVolumeAdvance(old, next, i, work_, work_+4096, 4096)) return false;
        }
        out = next;
        return true;
    }
};
} // namespace iceland_volume
