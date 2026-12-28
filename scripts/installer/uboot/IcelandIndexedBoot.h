// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Only for an immutable, signed physical index fully cross-checked against
// the logical volume contents at build time. Every reader, including the
// later RAM trial lower, must go through the same revocable frozen session.
#include "IcelandBootAudit.h"
#include "IcelandTransition.h"

namespace iceland_audit {
template<class Reader>
Result indexed(const iceland_system::Window &window, const persist::Overlay &layout, Reader &reader,
               const uint8_t *data, size_t length, const uint8_t (&pin)[48],
               const Sha384Stream &sha, void *scratch, size_t scratchBytes, Snapshot *result,
               const uint8_t (&container)[16], uint64_t xid) {
    if (!result) return Result::Invalid;
    *result = {};
    if (!window.opened || !window.ready || !window.installed || window.installed > layout.present ||
        layout.present > iceland_system::kMaxPresent || !scratch || scratchBytes != kScratch ||
        !sha.ctx || !sha.begin || !sha.update || !sha.finish || !xid) return Result::Invalid;
    Pinned trusted{sha, pin};
    VolumeMap map;
    if (!map.load(data, length, Pinned::match, &trusted)) return Result::Map;
    Disk<Reader> disk(layout, reader);
    Snapshot before{}, after{};
    if (!checkpointMatches(map, Disk<Reader>::single, &disk, scratch, scratchBytes, nullptr, &before) ||
        before.xid != xid || memcmp(before.container, container, 16) ||
        !transition::shape(before)) return Result::Before;
    // Recheck the map and the live checkpoint. Untouched payload chunks
    // have NOT been read. Only the exhaustive path may return Complete.
    if (!Pinned::match(&trusted, data, length)) return Result::Map;
    if (!checkpointMatches(map, Disk<Reader>::single, &disk, scratch, scratchBytes, nullptr, &after) ||
        !sameSnapshot(before, after)) return Result::After;
    *result = after;
    return Result::Indexed;
}
} // namespace iceland_audit
