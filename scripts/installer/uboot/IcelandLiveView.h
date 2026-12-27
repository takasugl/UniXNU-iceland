// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "IcelandTransition.h"

// Serialized logical COW view. The caller owns the authenticated
// immutable lower, immutable range map, separate scratch, and an initially
// empty *private* delta. IO.read(...,true) overlays staged data, false reads
// the lower only. stage and sync must never write to the lower or publish.
// Keep that contract through finish. Rejecting any request discards the trial.
// These checks do not authenticate the delta, establish extent ownership,
// prove crash durability, or authorize device writes or a root mount.
namespace iceland_volume {
// Lab profile of linux-apfs-rw 03187127. Strict single-volume mode or a
// shared Data session with an explicit, per-session VM opt-in.
// The descriptor copy is written on commit, block zero on final unmount.
// Save the previous container and all four APSBs in additional scratch.
constexpr size_t kLiveScratch = kCheckpointScratch + 5*4096;
template<class IO> class LiveView {
    enum class State { Fresh, Active, Closed, Finished };
    const VolumeMap &map_;
    IO &io_;
    State state_ = State::Fresh;
    Snapshot before_{}, last_{};
    bool mapped_ = false, final_ = false, shared_ = false;
    uint64_t descriptor_ = 0;
    uint8_t *nx_ = nullptr;
    uint8_t *ap(unsigned slot) { return nx_+(1+slot)*4096; }
    unsigned allowed_ = 0;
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
    bool permitted(const Snapshot &from, const Snapshot &to) const {
        unsigned changed = 0;
        for (unsigned i = 0; i < 4; ++i)
            if (from.slots[i].xid != to.slots[i].xid) changed |= 1u << i;
        return changed && !(changed & ~allowed_);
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
            next.xid != last_.xid+1 || !permitted(last_, next) || !io_.read(p, work_, true) ||
            !validContainerAdvance(last_, next, nx_, work_, 4096)) return false;
        memcpy(nx_, work_, 4096);
        for (unsigned i = 0; i < 4; ++i) {
            if (!io_.read(next.slots[i].page, work_, true) ||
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
    constexpr LiveView(const VolumeMap &map, IO &io) : map_(map), io_(io) {}
    LiveView(const LiveView &) = delete;
    LiveView &operator=(const LiveView &) = delete;

    bool open(const Snapshot &expected, unsigned slot, void *work, size_t bytes) {
        if (state_ != State::Fresh || bytes < kLiveScratch || (slot != 1 && slot != 3) ||
            !checkpointMatches(map_, base, &io_, work, bytes, nullptr, &before_) ||
            !sameSnapshot(before_, expected) || !transition::shape(before_)) return stop();
        allowed_ = 1u << slot;
        mapped_ = final_ = shared_ = false;
        descriptor_ = 0;
        work_ = static_cast<uint8_t *>(work);
        last_ = before_;
        nx_ = work_ + kCheckpointScratch;
        if (!io_.read(checkpoint::mainPage, nx_, false)) return stop();
        for (unsigned i = 0; i < 4; ++i)
            if (!io_.read(before_.slots[i].page, ap(i), false)) return stop();
        state_ = State::Active;
        return true;
    }
    bool openShared(const Snapshot &expected, void *work, size_t bytes) {
        if (!open(expected, 1, work, bytes)) return false;
        shared_ = true;
        return true;
    }
    // Do not widen permission between the two descriptors of a checkpoint.
    bool allowVM() {
        constexpr unsigned vm = 1u << 3;
        if (state_ != State::Active || !shared_ || final_ || (mapped_ && !(allowed_ & vm)))
            return stop();
        allowed_ |= vm;
        return true;
    }
    bool primary() const { return state_ == State::Active && final_; }

    // Caller first publishes the finished delta as the new immutable lower
    // and supplies a fresh empty pending view. Recheck it through open().
    bool reopen(const Snapshot &expected, unsigned slot, void *work, size_t bytes) {
        if (state_ != State::Finished || !sameSnapshot(expected, last_)) return stop();
        state_ = State::Fresh;
        return slot ? open(expected, slot, work, bytes) : openShared(expected, work, bytes);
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
        for (uint32_t i = 0; i < n; ++i) {
            // The live OMAP, its leaf and all four current APSBs must
            // survive until a validated descriptor selects fresh pages.
            for (unsigned j = 0; j < 6; ++j)
                if (transition::location(last_,j) == p+i) return stop();
            if (final_ || !io_.stage(p+i, src+4096*i) || !track(p+i)) return stop();
        }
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
            !sameSnapshot(last_, next) || !permitted(old, next) ||
            !pair(checkpoint::mainPage, checkpoint::mainPage) ||
            memcmp(nx_, work_+4096, 4096) ||
            !validContainerAdvance(old, next, work_, work_+4096, 4096)) return false;
        for (unsigned i = 0; i < 4; ++i) {
            const auto &a = old.slots[i], &b = next.slots[i];
            if (!pair(a.page,b.page) ||
                memcmp(ap(i), work_+4096, 4096) || !validVolumeAdvance(old, next, i, work_, work_+4096, 4096)) return false;
        }
        out = next;
        state_ = State::Finished;
        return true;
    }
};
} // namespace iceland_volume
