// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace iceland_volume {

// One serialized in-memory session. The caller exclusively owns the storage
// and locks every operation, including uses of borrowed pointers. A commit
// publishes to this object only. No persistence, map permission, authentication
// or checkpoint validation is implied. Enforce those above this layer.
// Ordered replay must retain every write. The disposable RAM profile
// instead keeps one pending and one committed row per logical page.
// End all borrowed reads before staging, aborting or committing.
template<bool Coalesce> class DeltaStorage {
    static constexpr uint64_t kFirst = 262400, kEnd = 78380800;
    static constexpr size_t kPage = 4096, kRecord = 8+kPage;
    // One-based record numbers. Store the page independently to validate a
    // sole record as well as two versions. Empty slots are entirely zero.
    static_assert(kEnd-1 <= UINT32_MAX, "slot key too small");
    struct Slot { uint32_t latest, committed, key; };
    static constexpr size_t kCost = kRecord + sizeof(size_t) + 2*sizeof(Slot);

    // Contiguous raw records, then one bucket number per write, then a
    // half-full-at-most hash table. No alignment required for any section.
    uint8_t *records_ = nullptr, *journal_ = nullptr, *table_ = nullptr;
    uint32_t limit_ = 0, used_ = 0, committed_ = 0;
    bool rejected_ = false;
    mutable bool corrupt_ = false;

    static bool valid(uint64_t p) { return p >= kFirst && p < kEnd; }
    uint8_t *record(size_t index) const { return records_ + index*kRecord; }
    static uint64_t page(const uint8_t *row) {
        uint64_t p = 0;
        for (unsigned i = 0; i < 8; ++i) p |= uint64_t(row[i]) << (8*i);
        return p;
    }
    bool corrupt() const { corrupt_ = true; return false; }
    size_t bucketFor(size_t i) const {
        size_t bucket;
        memcpy(&bucket, journal_ + i*sizeof(bucket), sizeof(bucket));
        return bucket;
    }
    bool load(size_t bucket, Slot &slot) const {
        if (bucket >= size_t(limit_)*2) return corrupt();
        memcpy(&slot, table_ + bucket*sizeof(Slot), sizeof(slot));
        // Store a redundant sum modulo 2^32. A single changed index, even
        // one selecting an older row of the same page, changes the decoded
        // key. This only detects accidental damage, not forged storage.
        slot.key -= slot.latest + slot.committed;
        return true;
    }
    bool checked(size_t bucket, Slot &slot) const {
        if (!load(bucket, slot)) return false;
        if (!slot.latest) return (!slot.committed && !slot.key) || corrupt();
        if (!valid(slot.key) || slot.latest > used_ || slot.committed > committed_ ||
            (slot.latest <= committed_ && slot.latest != slot.committed) ||
            bucketFor(slot.latest-1) != bucket || page(record(slot.latest-1)) != slot.key)
            return corrupt();
        if (slot.committed && slot.committed != slot.latest &&
            (bucketFor(slot.committed-1) != bucket || page(record(slot.committed-1)) != slot.key))
            return corrupt();
        return true;
    }
    void save(size_t bucket, Slot slot) {
        slot.key += slot.latest + slot.committed;
        memcpy(table_ + bucket*sizeof(Slot), &slot, sizeof(slot));
    }
    bool locate(uint64_t p, size_t &bucket, Slot &slot) const {
        // Mix high bits down before reducing, including for strided pages.
        const size_t slots = size_t(limit_)*2;
        uint32_t h = uint32_t(p ^ (p >> 16)) * 0x9e3779b1u;
        bucket = (h ^ (h >> 16)) % slots;
        for (size_t i = 0; i < slots; ++i) {
            if (!checked(bucket, slot)) return false;
            if (!slot.latest || slot.key == p) return true;
            if (++bucket == slots) bucket = 0;
        }
        return corrupt();
    }

    bool reject() {
        finish(false);
        rejected_ = true;
        return false;
    }

    // Use the saved bucket numbers, not fresh probes. On rollback a new
    // bucket may become vacant before a colliding entry is restored. Entries
    // predating this batch never depended on those previously vacant slots.
    // Duplicate writes to one bucket repeat the same assignment harmlessly.
    bool finish(bool publish) {
        // Validate the whole suffix before touching even the first slot.
        // A superseded row must still belong to the same bucket and key.
        for (size_t i = committed_; i < used_; ++i) {
            Slot slot;
            if (!checked(bucketFor(i), slot) || slot.latest <= i ||
                (Coalesce && slot.latest != i+1) || page(record(i)) != slot.key)
                return corrupt();
        }
        // Validate the entire transaction above before overwriting a prior
        // version. In RAM mode each bucket occurs just once in this suffix.
        // Copies only move toward the front, never into an unread row.
        uint32_t keep = committed_;
        for (size_t i = committed_; i < used_; ++i) {
            size_t bucket = bucketFor(i);
            Slot slot;
            if (!load(bucket, slot)) return false;
            if (publish && Coalesce) {
                const uint32_t to = slot.committed ? slot.committed-1 : keep++;
                if (to != i) {
                    memcpy(record(to), record(i), kRecord);
                    memcpy(journal_ + size_t(to)*sizeof(bucket), &bucket, sizeof(bucket));
                }
                slot.latest = slot.committed = to+1;
            } else if (publish) slot.committed = slot.latest;
            else if (slot.committed) slot.latest = slot.committed;
            else slot = {};
            save(bucket, slot);
        }
        if (publish) committed_ = Coalesce ? keep : used_;
        if (used_ != committed_) {
            memset(record(committed_), 0, size_t(used_-committed_)*kRecord);
            used_ = committed_;
        }
        return true;
    }

public:
    constexpr DeltaStorage() = default;
    DeltaStorage(const DeltaStorage &) = delete;
    DeltaStorage &operator=(const DeltaStorage &) = delete;

    static constexpr size_t bytesFor(uint32_t maxWrites) {
        return size_t(maxWrites) > SIZE_MAX/kCost ? 0 : size_t(maxWrites)*kCost;
    }

    bool init(void *storage, size_t bytes, uint32_t maxWrites) {
        const size_t need = bytesFor(maxWrites);
        const uintptr_t start = reinterpret_cast<uintptr_t>(storage);
        const uintptr_t self = reinterpret_cast<uintptr_t>(this);
        if (records_ || !storage || !need || bytes < need || bytes > UINTPTR_MAX-start ||
            (start < self+sizeof(*this) && self < start+need)) return false;
        limit_ = maxWrites;
        records_ = static_cast<uint8_t *>(storage);
        journal_ = records_ + size_t(limit_)*kRecord;
        table_ = journal_ + size_t(limit_)*sizeof(size_t);
        memset(table_, 0, size_t(limit_)*2*sizeof(Slot));
        return true;
    }

    // A rejected write discards the entire unpublished suffix. Explicitly
    // abort before reusing that capacity. Already committed rows never move.
    bool stage(uint64_t p, const uint8_t *in) {
        if (!records_ || rejected_ || corrupt_) return false;
        size_t bucket;
        Slot slot;
        if (!in || kPage > UINTPTR_MAX-reinterpret_cast<uintptr_t>(in) || !valid(p) ||
            (!Coalesce && used_ == limit_)) return reject();
        if (!locate(p, bucket, slot)) return false;
        // A committed row remains the immutable lower for this checkpoint.
        if (Coalesce && slot.latest > committed_) {
            memmove(record(slot.latest-1)+8, in, kPage);
            return true;
        }
        if (Coalesce && used_ == limit_) return reject();
        uint8_t *row = record(used_);
        memmove(row+8, in, kPage);
        for (unsigned i = 0; i < 8; ++i) row[i] = uint8_t(p >> (8*i));
        memcpy(journal_ + size_t(used_)*sizeof(bucket), &bucket, sizeof(bucket));
        slot.latest = ++used_;
        slot.key = uint32_t(p);
        save(bucket, slot);
        return true;
    }

    // A clean miss allows a read from the lower, including outside the
    // container. Corrupt indices permanently retire this instance.
    bool lookup(uint64_t p, bool staged, const uint8_t *&out) const {
        out = nullptr;
        if (!records_ || corrupt_) return false;
        if (!valid(p)) return true;
        size_t bucket;
        Slot slot;
        if (!locate(p, bucket, slot)) return false;
        const uint32_t n = staged ? slot.latest : slot.committed;
        if (n) out = record(n-1)+8;
        return true;
    }
    const uint8_t *find(uint64_t p, bool staged) const {
        const uint8_t *out;
        return lookup(p, staged, out) ? out : nullptr;
    }

    bool commit() {
        return records_ && !rejected_ && !corrupt_ && finish(true);
    }
    bool abort() {
        if (!records_ || corrupt_ || !finish(false)) return false;
        rejected_ = false;
        return true;
    }

    // PageDelta exports ordered rows, including repeats and pending writes.
    // RAM mode counts resident versions only and cannot export a replay log.
    size_t count() const { return corrupt_ ? 0 : used_; }
    const uint8_t *records() const { return Coalesce || corrupt_ ? nullptr : records_; }
};

using PageDelta = DeltaStorage<false>;
using RamPageDelta = DeltaStorage<true>;

} // namespace iceland_volume
