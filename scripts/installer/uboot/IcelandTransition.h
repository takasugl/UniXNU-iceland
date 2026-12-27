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

inline bool volumeBound(const Snapshot &s, unsigned index, const uint8_t *p) {
    using namespace checkpoint;
    const auto &v = s.slots[index];
    if (!object(p, v.oid, v.xid, 13) || memcmp(p+32, "APSB", 4) || u32(p+36) != index ||
        u64(p+40) != (index < 2 ? 18u : 2u) || u64(p+48) || u64(p+56) > 1 ||
        u64(p+88) > blocks || u64(p+160) || u64(p+168) || u64(p+216) ||
        memcmp(p+240, v.uuid, 16) || u64(p+264) != 1 || u16(p+964) != v.role ||
        memcmp(p+1008, v.group, 16)) return false;
    // The volume OMAP and extent-reference roots are physical. The file
    // system root at +136 is virtual and must not be treated as a page.
    for (unsigned pos = 128; pos <= 144; pos += 16) {
        const uint64_t page = u64(p+pos);
        if (!page) continue;
        if (!ordinary(page) || page == u64(p+152) || page == u64(p+(pos == 128 ? 144 : 128)))
            return false;
        for (unsigned i = 0; i < 6; ++i)
            if (mainPage+page == location(s, i)) return false;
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

// Read each APSB from the corresponding snapshot's slot.page. Validate
// all four pairs before accepting a candidate. These checks do not walk
// the volume's object trees or establish ownership of data extents.
inline bool validVolumeAdvance(const Snapshot &before, const Snapshot &after, unsigned slot,
                               const uint8_t *oldAP, const uint8_t *newAP, size_t bytes) {
    using namespace checkpoint;
    if (slot >= 4 || !oldAP || !newAP || bytes != 4096 || !validAdvance(before, after) ||
        !transition::volumeBound(before, slot, oldAP) ||
        !transition::volumeBound(after, slot, newAP)) return false;
    // A reused address after multiple transactions need not mean identical
    // content. Compare versions, never just addresses.
    if (slot == 0 || slot == 2 || before.slots[slot].xid == after.slots[slot].xid)
        return !memcmp(oldAP, newAP, 4096);
    // Data/VM: retain feature words, reserve and quota, crypto state and
    // tree types, virtual root, snapshot/revert fields, UUID, flags, format
    // record, name, role, group and extensions. Modification records,
    // timestamps, accounting and the two physical tree roots may change.
    if (memcmp(oldAP+24, newAP+24, 40) || memcmp(oldAP+72, newAP+72, 16) ||
        memcmp(oldAP+96, newAP+96, 32) || u64(oldAP+136) != u64(newAP+136) ||
        memcmp(oldAP+152, newAP+152, 24) || memcmp(oldAP+264, newAP+264, 56) ||
        memcmp(oldAP+704, newAP+704, 256) || memcmp(oldAP+964, newAP+964, 4096-964) ||
        bool(u64(oldAP+128)) != bool(u64(newAP+128)) ||
        bool(u64(oldAP+144)) != bool(u64(newAP+144))) return false;
    return u64(newAP+176) >= u64(oldAP+176) && u64(newAP+224) >= u64(oldAP+224) &&
           u64(newAP+232) >= u64(oldAP+232) && u32(newAP+960) >= u32(oldAP+960);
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
