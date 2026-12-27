// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// In-memory staging only. No device access, mount or commit authority.
#include "IcelandVolumeMap.h"

namespace iceland_volume {

class WriteTicket {
    friend class Batch;
    uint64_t batch_ = 0, xid_ = 0, page_ = 0;
    uint32_t serial_ = 0, count_ = 0;
};

// One batch per staging area. Serialize all its methods with the same
// external lock. Keep the map and its verified backing alive and immutable.
// Rejection does not cancel the caller's outstanding operations: drain them
// before destroying the batch or reusing any memory they may still touch.
class Batch {
    enum class State : uint8_t { Empty, Open, Rejected, Sealed };
    struct Slot {
        uint64_t page;
        uint32_t count, serial;
    };
    static constexpr uint64_t kMain = 262400, kEnd = 78380800;
    static constexpr uint32_t kLimit = 8192;
    Slot slots_[8] = {};
    State state_ = State::Empty;
    uint32_t pages_ = 0;
    uint64_t id_ = 0, xid_ = 0;
    const VolumeMap *map_ = nullptr;

    // Independent staging areas may use different locks. Issue one identity
    // per begin, even if an address and checkpoint are reused. Never wrap.
    static uint64_t allocateID() {
        static uint64_t last = 0;
        uint64_t previous = __atomic_load_n(&last, __ATOMIC_RELAXED);
        while (previous != UINT64_MAX) {
            if (__atomic_compare_exchange_n(&last, &previous, previous+1, false,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return previous+1;
        }
        return 0;
    }

    bool fail() {
        if (state_ != State::Sealed) state_ = State::Rejected;
        return false;
    }

public:
    constexpr Batch() = default;
    Batch(const Batch &) = delete;
    Batch &operator=(const Batch &) = delete;

    bool begin(const VolumeMap &map, uint64_t xid) {
        if (state_ != State::Empty || !map.valid() || !xid || xid == UINT64_MAX) return fail();
        id_ = allocateID();
        if (!id_) return fail();
        map_ = &map;
        xid_ = xid;
        state_ = State::Open;
        return true;
    }

    // All accepted reservations count against the budget, including later
    // overwrites of completed pages. Only disjoint requests may be in flight.
    bool reserve(uint64_t page, uint32_t count, WriteTicket &ticket) {
        ticket = {};
        if (state_ != State::Open || !count || count > 32 || count > kLimit-pages_ ||
            page < kMain || page >= kEnd || count > kEnd-page ||
            !map_->permitsWrite(page, count)) return fail();
        Slot *space = nullptr;
        for (auto &s : slots_) {
            if (!s.count) space = &s;
            else if (s.page < page+count && page < s.page+s.count) return fail();
        }
        if (!space) return fail();
        // The cumulative page count increases strictly, with a maximum of 8192.
        pages_ += count;
        *space = {page, count, pages_};
        ticket.batch_ = id_;
        ticket.xid_ = xid_;
        ticket.page_ = page;
        ticket.count_ = count;
        ticket.serial_ = pages_;
        return true;
    }

    bool finish(const WriteTicket &ticket, bool success) {
        if (state_ != State::Open || !success || ticket.batch_ != id_ ||
            ticket.xid_ != xid_ || !ticket.serial_) return fail();
        for (auto &s : slots_) {
            if (s.serial != ticket.serial_) continue;
            if (s.page != ticket.page_ || s.count != ticket.count_ ||
                !map_->permitsWrite(s.page, s.count)) return fail();
            s = {};
            return true;
        }
        return fail();
    }

    // xid is the caller's freshly rechecked *base* transaction. The staged
    // result still needs its own content, checkpoint and transition checks.
    bool seal(uint64_t xid) {
        if (state_ != State::Open || !pages_ || xid != xid_ || !map_->valid()) return fail();
        for (const auto &s : slots_) if (s.count) return fail();
        state_ = State::Sealed;
        return true;
    }

    void reject() { fail(); }
};

static_assert(sizeof(Batch) <= 256 && sizeof(WriteTicket) <= 32, "staging metadata grew");
} // namespace iceland_volume
