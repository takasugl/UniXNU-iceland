// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// OPD2513 rc9. Strict subset of the Apple File System Reference structures
// used by onepluspad-2pro-macos v0.16.0 image/apfs-tools. Read-only veto.
// This does not authenticate content, walk volume extents or authorize boot.
#include "IcelandVolumeMap.h"

namespace iceland_volume {
constexpr size_t kCheckpointScratch = 8192;
using ReadPage = bool (*)(void *, uint64_t absoluteDiskPage, uint8_t *out);

// Coordinates are absolute logical 4096-byte disk pages. A snapshot records
// one inspected checkpoint, never authority to mount or change the store.
struct Slot {
    uint64_t oid, xid, page;
    uint8_t uuid[16], group[16];
    uint32_t role;
};
struct Snapshot {
    uint8_t container[16];
    uint64_t xid, omap, leaf;
    Slot slots[4];
};

inline bool sameSnapshot(const Snapshot &a, const Snapshot &b) {
    if (!a.xid || a.xid != b.xid || a.omap != b.omap || a.leaf != b.leaf ||
        memcmp(a.container, b.container, sizeof(a.container))) return false;
    for (unsigned i = 0; i < 4; ++i) {
        const auto &s = a.slots[i], &t = b.slots[i];
        if (s.oid != t.oid || s.xid != t.xid || s.page != t.page || s.role != t.role ||
            memcmp(s.uuid, t.uuid, sizeof(s.uuid)) || memcmp(s.group, t.group, sizeof(s.group)))
            return false;
    }
    return true;
}

namespace checkpoint {
constexpr uint64_t mainPage = 262400, blocks = 78380800 - mainPage;
// Main container layout of the pinned image. Never let a modified block
// zero relocate, shorten or expand the descriptor scan.
constexpr uint64_t desc = 3538320, dataStart = 3529017;
constexpr unsigned descriptors = 96, dataBlocks = 8976;
static_assert(dataStart+dataBlocks <= desc && desc+descriptors < blocks, "ring geometry");

inline uint16_t u16(const uint8_t *p) { return uint16_t(p[0] | uint16_t(p[1]) << 8); }
inline uint32_t u32(const uint8_t *p) { return uint32_t(u16(p)) | uint32_t(u16(p+2)) << 16; }
inline uint64_t u64(const uint8_t *p) { return uint64_t(u32(p)) | uint64_t(u32(p+4)) << 32; }
inline bool empty(const uint8_t *p, size_t n) {
    while (n--) if (*p++) return false;
    return true;
}
inline bool checksum(const uint8_t *p) {
    // APFS Fletcher-64. No intermediate can exceed 1022*1023*2^31.
    constexpr uint64_t mod = 0xffffffffULL;
    uint64_t a = 0, b = 0;
    for (unsigned i = 8; i < 4096; i += 4) {
        a += u32(p+i);
        b += a;
    }
    const uint64_t first = mod - (a+b)%mod;
    return u32(p) == first && u32(p+4) == mod - (a+first)%mod;
}
inline bool object(const uint8_t *p, uint64_t oid, uint64_t xid, uint32_t kind, uint32_t subtype = 0) {
    return u64(p+8) == oid && u64(p+16) == xid && u32(p+24) == kind &&
           u32(p+28) == subtype && checksum(p);
}
inline bool ordinary(uint64_t page) {
    return page && page < blocks && !(page >= desc && page < desc+descriptors) &&
           !(page >= dataStart && page < dataStart+dataBlocks);
}
inline bool geometry(const uint8_t *nx, uint64_t xid) {
    if (!xid || xid == UINT64_MAX || !object(nx, 1, xid, 0x80000001) ||
        memcmp(nx+32, "NXSB", 4) || u32(nx+36) != 4096 || u64(nx+40) != blocks ||
        u64(nx+48) || u64(nx+56) || u64(nx+64) != 2 || empty(nx+72, 16) ||
        u64(nx+96) != xid+1 || u32(nx+104) != descriptors || u32(nx+108) != dataBlocks ||
        u64(nx+112) != desc || u64(nx+120) != dataStart || u32(nx+180) != 100 ||
        !empty(nx+216, 96*8)) return false;
    const unsigned cp = u32(nx+136), first = u32(nx+144), count = u32(nx+148);
    if (cp >= descriptors || u32(nx+140) != 2 || (cp+2)%descriptors != u32(nx+128) ||
        first >= dataBlocks || !count || count > 101 || (first+count)%dataBlocks != u32(nx+132))
        return false;
    for (unsigned i = 0; i < 4; ++i) {
        const uint64_t oid = u64(nx+184+8*i);
        if (oid < 1024 || oid >= u64(nx+88)) return false;
        for (unsigned j = 0; j < i; ++j) if (u64(nx+184+8*j) == oid) return false;
    }
    return true;
}
inline bool checkpointMap(const uint8_t *p, const uint8_t *nx, uint64_t address, uint64_t xid) {
    const unsigned count = u32(nx+148);
    if (!count || count > (4096-40)/40 || !object(p, address, xid, 0x4000000c) ||
        u32(p+32) != 1 || u32(p+36) != count) return false;
    bool space = false, reaper = false;
    for (unsigned i = 0; i < count; ++i) {
        const auto *m = p+40+40*i;
        const uint64_t oid = u64(m+24);
        if (oid < 1024 || oid >= u64(nx+88) || u32(m+8) != 4096 || u32(m+12) || u64(m+16) ||
            u64(m+32) != dataStart+(u32(nx+144)+i)%dataBlocks) return false;
        for (unsigned j = 0; j < i; ++j) if (u64(p+64+40*j) == oid) return false;
        // The container allocates both ephemeral and virtual object IDs.
        for (unsigned j = 0; j < 4; ++j) if (oid == u64(nx+184+8*j)) return false;
        switch (u32(m)) {
        case 0x80000005:
            if (space || u32(m+4) || oid != u64(nx+152)) return false;
            space = true;
            break;
        case 0x80000011:
            if (reaper || u32(m+4) || oid != u64(nx+168)) return false;
            reaper = true;
            break;
        case 0x80000012:
            if (u32(m+4)) return false;
            break;
        case 0x80000002:
            if (u32(m+4) != 9) return false;
            break;
        default: return false;
        }
    }
    return space && reaper;
}

struct Location { uint64_t oid, xid, page; };

inline bool locations(const uint8_t *p, const uint8_t *nx, uint64_t address, uint64_t xid,
                      Location (&out)[4]) {
    // Only the compact physical OMAP root leaf emitted by the pinned
    // installer. Four sorted live keys, no tombstones, history or snapshots.
    // Require canonical TOC positions before inspecting any key or value.
    if (!object(p, address, xid, 0x40000002, 11) || u16(p+32) != 7 || u16(p+34) ||
        u32(p+36) != 4 || u16(p+40) || u16(p+42) != 448 || u16(p+44) != 64 ||
        u16(p+46) != 3424 || u32(p+48) != 65535 || u32(p+52) != 65535 ||
        u32(p+4056) != 18 || u32(p+4060) != 4096 || u32(p+4064) != 16 ||
        u32(p+4068) != 16 || u32(p+4072) != 16 || u32(p+4076) != 16 ||
        u64(p+4080) != 4 || u64(p+4088) != 1) return false;
    uint64_t previous = 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (u16(p+56+4*i) != i*16 || u16(p+58+4*i) != (i+1)*16) return false;
        const auto *key = p+504+16*i, *value = p+4040-16*i;
        const uint64_t oid = u64(key), version = u64(key+8), page = u64(value+8);
        if (oid <= previous || !version || version > xid || u32(value) ||
            u32(value+4) != 4096 || !ordinary(page) || page == address || page == u64(nx+160))
            return false;
        previous = oid;
        unsigned slot = 0;
        while (slot < 4 && u64(nx+184+8*slot) != oid) ++slot;
        if (slot == 4) return false;
        for (const auto &old : out) if (page == old.page) return false;
        out[slot] = {oid, version, page};
    }
    return true;
}

inline bool volume(const uint8_t *p, const Location &v, unsigned slot, const VolumeMap &map) {
    static constexpr uint8_t vm[16] = {
        0xcc,0xf8,0x42,0x75,0x2f,0xb6,0x51,0x1c,0xba,0x6c,0xb9,0x94,0x40,0x2d,0xc4,0x87
    };
    if (!object(p, v.oid, v.xid, 13) || memcmp(p+32, "APSB", 4) || u32(p+36) != slot ||
        bool(u64(p+40)&16) != (slot < 2) || u64(p+216) || !(u64(p+264)&1)) return false;
    VolumeInfo info;
    if (!map.volume(slot & 2, info) || memcmp(p+1008, info.group, 16)) return false;
    if (slot == 0 || slot == 2)
        return mainPage+v.page == info.superblock && u16(p+964) == info.role &&
               !memcmp(p+240, info.uuid, 16);
    return map.permitsWrite(mainPage+v.page, 1) && u16(p+964) == (slot == 1 ? 64 : 8) &&
           !memcmp(p+240, slot == 1 ? info.group : vm, 16);
}
} // namespace checkpoint

// The caller must freeze a single logical view including the bitmap and
// zero-fill sparse holes. read() returns true only for a full page. The map
// and its immutable backing, scratch, reader state and output are disjoint.
// The caller separately checks content and any trusted minimum transaction.
// On failure result is cleared and the legacy xid output stays unchanged.
inline bool checkpointMatches(const VolumeMap &map, ReadPage read, void *context, void *scratch,
                              size_t bytes, uint64_t *xid = nullptr, Snapshot *result = nullptr) {
    using namespace checkpoint;
    if (result) memset(result, 0, sizeof(*result));
    if (!map.valid() || !read || !scratch || bytes < kCheckpointScratch ||
        bytes > UINTPTR_MAX - reinterpret_cast<uintptr_t>(scratch) ||
        !map.permitsWrite(mainPage+desc, descriptors) ||
        !map.permitsWrite(mainPage+dataStart, dataBlocks)) return false;
    auto *nx = static_cast<uint8_t *>(scratch), *p = nx+4096;
    if (!read(context, mainPage, nx)) return false;
    const uint64_t current = u64(nx+16);
    if (!geometry(nx, current)) return false;
    const unsigned index = u32(nx+136);
    // Require the unique newest committed checkpoint to match block zero
    // byte-for-byte. A torn or newer descriptor must never cause fallback.
    for (unsigned i = 0; i < descriptors; ++i) {
        if (!read(context, mainPage+desc+i, p)) return false;
        if (i == index) {
            if (!checkpointMap(p, nx, desc+i, current)) return false;
        } else if (i == (index+1)%descriptors) {
            if (memcmp(p, nx, 4096)) return false;
        } else if (!empty(p, 4096)) {
            const uint64_t old = u64(p+16);
            if (!old || old >= current) return false;
            if (!memcmp(p+32, "NXSB", 4)) {
                if (!object(p, 1, old, 0x80000001)) return false;
            } else if (!object(p, desc+i, old, 0x4000000c)) return false;
        }
    }
    const uint64_t omap = u64(nx+160);
    if (!ordinary(omap) || !map.permitsWrite(mainPage+omap, 1) || !read(context, mainPage+omap, p) ||
        !object(p, omap, current, 0x4000000b) || u32(p+32) != 1 || u32(p+36) ||
        u32(p+40) != 0x40000002 || u32(p+44) != 0x40000002 || !empty(p+56, 32)) return false;
    const uint64_t leaf = u64(p+48);
    Location refs[4] = {};
    if (!ordinary(leaf) || leaf == omap || !map.permitsWrite(mainPage+leaf, 1) ||
        !read(context, mainPage+leaf, p) || !locations(p, nx, leaf, current, refs)) return false;
    Snapshot candidate{};
    memcpy(candidate.container, nx+72, 16);
    candidate.xid = current;
    candidate.omap = mainPage+omap;
    candidate.leaf = mainPage+leaf;
    for (unsigned i = 0; i < 4; ++i) {
        const auto &ref = refs[i];
        if (!read(context, mainPage+ref.page, p) || !volume(p, ref, i, map) ||
            !memcmp(candidate.container, p+240, 16)) return false;
        auto &slot = candidate.slots[i];
        slot.oid = ref.oid;
        slot.xid = ref.xid;
        slot.page = mainPage+ref.page;
        slot.role = u16(p+964);
        memcpy(slot.uuid, p+240, 16);
        memcpy(slot.group, p+1008, 16);
    }
    if (result) *result = candidate;
    if (xid) *xid = current;
    return true;
}
} // namespace iceland_volume
