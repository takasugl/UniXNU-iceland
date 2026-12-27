// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Endpoint consistency checks only. Both snapshots must already have passed
// checkpointMatches against the same pinned map, with content and freshness
// checked separately. No result here grants permission to write or mount.
#include "IcelandCheckpoint.h"

namespace iceland_volume {
namespace transition {

inline uint64_t location(const Snapshot &s, unsigned i) {
    return i == 0 ? s.omap : i == 1 ? s.leaf : s.slots[i-2].page;
}

inline bool shape(const Snapshot &s) {
    if (!s.xid || s.xid == UINT64_MAX || checkpoint::empty(s.container, 16)) return false;
    for (unsigned i = 0; i < 6; ++i) {
        const uint64_t page = location(s, i);
        if (page <= checkpoint::mainPage || !checkpoint::ordinary(page-checkpoint::mainPage))
            return false;
        for (unsigned j = 0; j < i; ++j) if (page == location(s, j)) return false;
    }
    constexpr uint32_t roles[] = {1, 64, 16, 8};
    for (unsigned i = 0; i < 4; ++i) {
        const auto &v = s.slots[i];
        if (v.role != roles[i] || v.oid < 1024 || v.oid == UINT64_MAX || !v.xid || v.xid > s.xid ||
            checkpoint::empty(v.uuid, 16) || !memcmp(s.container, v.uuid, 16)) return false;
        if (i < 2 ? memcmp(v.group, s.slots[1].uuid, 16) != 0 : !checkpoint::empty(v.group, 16))
            return false;
        for (unsigned j = 0; j < i; ++j) {
            if (s.slots[j].oid == v.oid || !memcmp(s.slots[j].uuid, v.uuid, 16)) return false;
        }
    }
    return true;
}

inline bool bound(const Snapshot &s, const uint8_t *nx) {
    using namespace checkpoint;
    if (!geometry(nx, s.xid) || memcmp(s.container, nx+72, 16) ||
        u64(nx+160) != s.omap-mainPage) return false;
    const uint64_t next = u64(nx+88), space = u64(nx+152), reaper = u64(nx+168);
    if (next == UINT64_MAX || space < 1024 || reaper < 1024 || space >= next ||
        reaper >= next || space == reaper) return false;
    for (unsigned i = 0; i < 4; ++i) {
        if (u64(nx+184+i*8) != s.slots[i].oid ||
            s.slots[i].oid == space || s.slots[i].oid == reaper) return false;
    }
    return true;
}
} // namespace transition

inline bool validAdvance(const Snapshot &before, const Snapshot &after) {
    using namespace transition;
    if (!shape(before) || !shape(after) || after.xid <= before.xid ||
        memcmp(before.container, after.container, 16)) return false;
    // Never accept a change of owner for one of the six metadata pages.
    // A single commit must copy the live OMAP and leaf to fresh addresses.
    // Across multiple transactions the same identity may rotate back onto
    // a retired page. This compares only strictly advancing final states;
    // it does not validate any intervening transaction or repeated XID.
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = 0; j < 6; ++j) {
            if (location(after, i) != location(before, j)) continue;
            if (i != j || (i < 2 && after.xid == before.xid+1)) return false;
        }
    }
    for (unsigned i = 0; i < 4; ++i) {
        const auto &a = before.slots[i], &b = after.slots[i];
        if (a.oid != b.oid || memcmp(a.uuid, b.uuid, 16) || memcmp(a.group, b.group, 16))
            return false;
        if (b.xid == a.xid) {
            if (b.page != a.page) return false;
            continue;
        }
        // Only Data and VM may change. A newly observed version has to
        // postdate the previous container, even after a long idle period.
        if ((i != 1 && i != 3) || b.xid <= before.xid ||
            (b.page == a.page && b.xid == before.xid+1)) return false;
    }
    return true;
}

// Compare the two exact primary NXSBs from those frozen views as well.
// Narrow lab profile: fields outside transaction IDs, ring cursors, the
// OMAP pointer and a nondecreasing next object ID must remain identical.
inline bool validContainerAdvance(const Snapshot &before, const Snapshot &after,
                                  const uint8_t *oldNX, const uint8_t *newNX, size_t bytes) {
    using namespace checkpoint;
    if (bytes != 4096 || !oldNX || !newNX || !validAdvance(before, after) ||
        !transition::bound(before, oldNX) || !transition::bound(after, newNX)) return false;
    if (u64(newNX+88) < u64(oldNX+88) || u64(oldNX+152) != u64(newNX+152) ||
        memcmp(oldNX+168, newNX+168, 4096-168)) return false;
    // For a single commit, start at the previous end of each ring. For
    // distant endpoints descriptor rotations need not equal the XID delta.
    if (after.xid == before.xid+1 &&
        (u32(oldNX+128) != u32(newNX+136) || u32(oldNX+132) != u32(newNX+144))) return false;
    return true;
}
} // namespace iceland_volume
