// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Offline redo protocol for already validated, frozen OPD2513 transactions.
// Does not locate a journal, enable UFS or grant any mount authority.
// The caller supplies exclusive storage and a separate current receipt.
// A receipt from the journal itself is never acceptable as that input.
#include "IcelandBootAudit.h"
#include "IcelandTransition.h"

namespace iceland_redo {
using iceland_volume::Sha384Stream;
using iceland_volume::VolumeMap;
using iceland_volume::Snapshot;
using iceland_system::kPayload;
using iceland_system::kMain;
using iceland_system::kEnd;
constexpr size_t kPage = 4096, kLimit = 8192;
struct Record { uint8_t address[8], oldPage[kPage], newPage[kPage]; };
struct Marker { uint8_t bytes[kPage]; };
static_assert(sizeof(Record) == 8200 && sizeof(Marker) == 4096, "exact layout");

inline uint64_t block(const Record &r) { return iceland_volume::checkpoint::u64(r.address); }
inline void put(uint8_t *dst, uint64_t n) {
    for (unsigned i = 0; i < 8; ++i) dst[i] = uint8_t(n >> (i*8));
}

inline const Record *find(const Record *rows, size_t count, uint64_t wanted) {
    size_t a = 0, b = count;
    while (a < b) {
        const size_t mid = a+(b-a)/2;
        if (block(rows[mid]) < wanted) a = mid+1;
        else b = mid;
    }
    return a < count && block(rows[a]) == wanted ? rows+a : nullptr;
}

inline bool allowed(const VolumeMap &map, const Record *rows, size_t count) {
    if (!map.valid() || !rows || !count || count > kLimit+kPayload-1) return false;
    uint64_t previous = 0;
    size_t payload = 0;
    for (size_t i = 0; i < count; ++i) {
        const Record &r = rows[i];
        const uint64_t b = block(r);
        if (b <= previous || b >= kPayload+kEnd) return false;
        previous = b;
        if (b < kPayload) {
            if (!map.permitsBitmapChange(b-1, r.oldPage, r.newPage, kPage)) return false;
        } else if (++payload > kLimit || b < kPayload+kMain || !map.permitsWrite(b-kPayload, 1))
            return false;
    }
    if (!find(rows, count, kPayload+kMain)) return false;
    // A newly visible bit must correspond to a recorded payload. Otherwise
    // an allocated bit might disclose physical bytes left under a hole.
    for (size_t i = 0; i < count && block(rows[i]) < kPayload; ++i) {
        const Record &r = rows[i];
        for (size_t j = 0; j < kPage; ++j) {
            const unsigned diff = r.newPage[j] ^ r.oldPage[j];
            if (!diff) continue;
            for (unsigned bit = 0; bit < 8; ++bit)
                if ((diff >> bit) & 1) {
                    const uint64_t page = ((block(r)-1)*kPage+j)*8+bit;
                    if (!find(rows, count, kPayload+page)) return false;
                }
        }
    }
    return true;
}

// Seal only after the candidate's APFS content, checkpoint, protected
// extents and changed-page readback checks have succeeded. No raw pointers,
// host padding or absolute device locations are serialized.
inline bool seal(const Snapshot &old, const Snapshot &next, const uint8_t (&pin)[48],
                 const VolumeMap &map, const Record *rows, size_t count, const Sha384Stream &sha,
                 Marker &out) {
    out = {};
    if (!allowed(map, rows, count) || !sha.begin || !sha.update || !sha.finish ||
        iceland_volume::checkpoint::empty(pin, 48)) return false;
    const auto *nx = find(rows, count, kPayload+kMain);
    if (!nx || !iceland_volume::validContainerAdvance(old, next, nx->oldPage, nx->newPage, kPage))
        return false;
    // A primary alone is not a checkpoint. Require the matching map and
    // exact superblock copy at the two new descriptor ring positions.
    namespace cp = iceland_volume::checkpoint;
    const auto slot = cp::u32(nx->newPage+136);
    const auto *table = find(rows, count, kPayload+kMain+cp::desc+slot);
    const auto *copy = find(rows, count, kPayload+kMain+cp::desc+(slot+1)%cp::descriptors);
    if (!table || !copy || memcmp(nx->newPage, copy->newPage, kPage) ||
        !cp::checkpointMap(table->newPage, nx->newPage, cp::desc+slot, next.xid)) return false;
    auto *p = out.bytes;
    memcpy(p, "ICEREDO1", 8);
    memcpy(p+8, pin, 48);
    memcpy(p+56, old.container, 16);
    put(p+72, old.xid);
    put(p+80, next.xid);
    put(p+88, count);
    if (!sha.begin(sha.ctx) || !sha.update(sha.ctx, p, 96)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!sha.update(sha.ctx, rows[i].address, 8) ||
            !sha.update(sha.ctx, rows[i].oldPage, kPage) ||
            !sha.update(sha.ctx, rows[i].newPage, kPage)) return false;
    return sha.finish(sha.ctx, p+96);
}

enum class Phase : unsigned { Payload, Bitmap, Primary };
inline Phase phase(const Record &r) {
    if (block(r) < kPayload) return Phase::Bitmap;
    return block(r) == kPayload+kMain ? Phase::Primary : Phase::Payload;
}

inline bool compatible(const Record &r, const uint8_t *current) {
    // Permit old bytes, new bytes or an interrupted mixture of the two.
    // Reject unrelated changes even if the journal is otherwise intact.
    for (unsigned i = 0; i < kPage; ++i)
        if (current[i] != r.oldPage[i] && current[i] != r.newPage[i]) return false;
    return true;
}

// All storage access is injected by the caller. Keep rows immutable and the
// base isolated until a full reopen succeeds. Stop immediately on any error.
// The marker remains durable for a second recovery if this attempt stops.
template<class IO>
bool replay(IO &io, const Snapshot &old, const Snapshot &next, const uint8_t (&pin)[48],
            const VolumeMap &map, const Record *rows, size_t count, const Sha384Stream &sha,
            const Marker &receipt, const Marker &commit, Marker &scratch) {
    if (&receipt == &commit || &scratch == &receipt || &scratch == &commit ||
        memcmp(receipt.bytes, commit.bytes, kPage) ||
        !seal(old, next, pin, map, rows, count, sha, scratch) ||
        memcmp(receipt.bytes, scratch.bytes, kPage)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!io.read(block(rows[i]), scratch.bytes) || !compatible(rows[i], scratch.bytes)) return false;
    for (unsigned step = 0; step < 3; ++step) {
        const auto stage = static_cast<Phase>(step);
        for (size_t i = 0; i < count; ++i) {
            const auto &r = rows[i];
            if (phase(r) != stage) continue;
            if (!io.read(block(r), scratch.bytes) || !compatible(r, scratch.bytes)) return false;
            if (memcmp(scratch.bytes, r.newPage, kPage) && !io.write(block(r), r.newPage, stage))
                return false;
        }
        if (!io.sync(stage)) return false;
        for (size_t i = 0; i < count; ++i)
            if (phase(rows[i]) == stage && (!io.read(block(rows[i]), scratch.bytes) ||
                memcmp(scratch.bytes, rows[i].newPage, kPage))) return false;
    }
    // A later flush must not have invalidated an earlier phase.
    for (size_t i = 0; i < count; ++i)
        if (!io.read(block(rows[i]), scratch.bytes) ||
            memcmp(scratch.bytes, rows[i].newPage, kPage)) return false;
    return true;
}
} // namespace iceland_redo
