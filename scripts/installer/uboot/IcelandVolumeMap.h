// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// ICEMAP01, OPD2513 only. This is a read-only range index. It does not
// verify volume contents, authorize a mount or perform any I/O.
//
// The caller owns the immutable backing bytes. Pin them before load() and
// keep them immutable and alive while using the view. Serialize reloads with
// all readers. The verifier must check the *whole* buffer against a trusted
// digest obtained independently of this buffer. The two embedded digests
// are inputs for a separate content verifier; they do not authenticate a map.
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace iceland_volume {

// Range and VolumeInfo report absolute 4096-byte logical disk pages.
// The outer store bitmap has its own zero-based index.
struct Range {
    uint64_t start, count;
};
struct VolumeInfo {
    uint32_t slot, role;
    uint8_t uuid[16], group[16];
    uint64_t superblock, range_count;
    uint8_t digest[48];
};

class VolumeMap {
    static constexpr uint64_t kDisk = 78381056, kIsc = 256, kMain = 262400, kEnd = 78380800;
    static constexpr uint64_t kLength = kEnd - kMain;
    static constexpr size_t kBitmapBytes = 4096, kBitmapWidth = kBitmapBytes*8;
    static_assert(kDisk % kBitmapWidth == 0 && kIsc % 8 == 0 && kMain % 8 == 0 && kEnd % 8 == 0,
                  "Bitmap limits must be exact");
    static constexpr size_t kHeader = 32, kItem = 104, kSpan = 16, kLimit = 1u << 20;
    static constexpr size_t kMinimum = kHeader + 2*(kItem+kSpan);
    static constexpr size_t kMaximum = kHeader + 2*(kItem+kLimit*kSpan);

    struct Entry {
        VolumeInfo info;
        const uint8_t *ranges;
    };
    Entry entries_[2] = {};
    bool valid_ = false;

    static uint32_t le32(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    static uint64_t le64(const uint8_t *p) {
        return uint64_t(le32(p)) | uint64_t(le32(p+4)) << 32;
    }
    // Called only after validating the entry count and byte length.
    static Range span(const Entry &entry, uint64_t index) {
        const uint8_t *p = entry.ranges + index*kSpan;
        return {le64(p), le64(p+8)};
    }
    static bool parse(Entry &entry, unsigned which, const uint8_t *&p, size_t &left) {
        static constexpr uint8_t ids[2][16] = {
            {0x84,0x58,0x1e,0x99,0x85,0xbe,0x49,0x57,0xac,0x53,0x29,0x47,0xe8,0x87,0xb3,0xe4},
            {0x6c,0x5f,0xac,0x82,0x03,0x1f,0x54,0xa5,0xa3,0x82,0x70,0xbc,0xec,0xc8,0xcd,0xab}
        };
        static constexpr uint8_t groups[2][16] = {
            {0x0d,0x5a,0x03,0xba,0xa0,0x45,0x49,0x78,0xb6,0xc0,0xf3,0x8f,0xeb,0xd8,0xec,0x96},
            {}
        };
        if (left < kItem) return false;
        VolumeInfo &v = entry.info;
        v.slot = le32(p);
        v.role = le32(p+4);
        memcpy(v.uuid, p+8, 16);
        memcpy(v.group, p+24, 16);
        const uint64_t sb = le64(p+40);
        v.range_count = le64(p+48);
        memcpy(v.digest, p+56, 48);
        p += kItem;
        left -= kItem;
        if (v.slot != which*2 || v.role != (which ? 16u : 1u) ||
            memcmp(v.uuid, ids[which], 16) || memcmp(v.group, groups[which], 16) ||
            !sb || sb >= kLength || !v.range_count || v.range_count > kLimit ||
            v.range_count > left/kSpan) return false;
        v.superblock = kMain + sb;
        entry.ranges = p;
        uint64_t previousEnd = 0;
        bool covers = false;
        for (uint64_t i = 0; i < v.range_count; ++i) {
            const auto r = span(entry, i);
            // A zero start would map the shared container superblock.
            // Within a volume touching intervals must already be coalesced.
            if (r.start <= previousEnd || r.start >= kLength ||
                !r.count || r.count > kLength-r.start) return false;
            previousEnd = r.start + r.count;
            if (r.start <= sb && sb < previousEnd) covers = true;
        }
        const size_t bytes = size_t(v.range_count)*kSpan;
        p += bytes;
        left -= bytes;
        return covers;
    }
    static bool disjoint(const Entry &a, const Entry &b) {
        uint64_t i = 0, j = 0;
        while (i < a.info.range_count && j < b.info.range_count) {
            const auto x = span(a, i), y = span(b, j);
            if (x.start+x.count <= y.start) ++i;
            else if (y.start+y.count <= x.start) ++j;
            else return false;
        }
        return true;
    }
    static uint64_t firstEndingAfter(const Entry &entry, uint64_t start) {
        // Lower bound on the first interval ending strictly after start.
        uint64_t lo = 0, hi = entry.info.range_count;
        while (lo < hi) {
            const uint64_t mid = lo + (hi-lo)/2;
            const auto r = span(entry, mid);
            if (r.start+r.count <= start) lo = mid+1;
            else hi = mid;
        }
        return lo;
    }
    static bool intersects(const Entry &entry, uint64_t start, uint64_t end) {
        const uint64_t lo = firstEndingAfter(entry, start);
        return lo < entry.info.range_count && span(entry, lo).start < end;
    }
    // Binary search once per volume, then walk only the runs intersecting
    // the changed portion of this bitmap page. first/end are disk pages.
    static bool protectedBitsUnchanged(const Entry &entry, uint64_t base, uint64_t first, uint64_t end,
                                       const uint8_t *before, const uint8_t *after) {
        uint64_t i = firstEndingAfter(entry, first > kMain ? first-kMain : 0);
        for (; i < entry.info.range_count; ++i) {
            const auto r = span(entry, i);
            const uint64_t begin = kMain+r.start, limit = begin+r.count;
            if (begin >= end) break;
            const uint64_t lo = (begin > first ? begin : first) - base;
            const uint64_t hi = (limit < end ? limit : end) - base - 1;
            for (uint64_t b = lo/8; b <= hi/8; ++b) {
                unsigned mask = 0xff;
                if (b == lo/8) mask &= 0xffu << (lo%8);
                if (b == hi/8) mask &= 0xffu >> (7-hi%8);
                if ((before[b] ^ after[b]) & mask) return false;
            }
        }
        return true;
    }

public:
    using Verify = bool (*)(void *context, const uint8_t *bytes, size_t size);

    bool load(const void *data, size_t size, Verify verify, void *context = nullptr) {
        valid_ = false;
        const auto *p = static_cast<const uint8_t *>(data);
        if (!p || !verify || size < kMinimum || size > kMaximum || !verify(context, p, size)) return false;
        if (memcmp(p, "ICEMAP01", 8) || le32(p+8) != 1 || le32(p+12) != 4096 ||
            le64(p+16) != kDisk || le64(p+24) != 2) return false;
        p += kHeader;
        size -= kHeader;
        valid_ = parse(entries_[0], 0, p, size) && parse(entries_[1], 1, p, size) &&
                 !size && disjoint(entries_[0], entries_[1]);
        return valid_;
    }
    bool valid() const { return valid_; }

    bool volume(uint32_t slot, VolumeInfo &out) const {
        if (!valid_ || (slot != 0 && slot != 2)) return false;
        out = entries_[slot/2].info;
        return true;
    }
    bool range(uint32_t slot, uint64_t index, Range &out) const {
        if (!valid_ || (slot != 0 && slot != 2)) return false;
        const auto &entry = entries_[slot/2];
        if (index >= entry.info.range_count) return false;
        out = span(entry, index);
        out.start += kMain;
        return true;
    }

    // Entire requests must fit in a single APFS container. This is only
    // an additional veto: all existing UFS bounds and policy still apply.
    bool permitsWrite(uint64_t page, uint64_t count) const {
        if (!valid_ || !count || page < kIsc || page >= kEnd || count > kEnd-page) return false;
        if (page < kMain) return count <= kMain-page;
        const uint64_t start = page-kMain;
        return !intersects(entries_[0], start, start+count) &&
               !intersects(entries_[1], start, start+count);
    }

    // bitmapPage is zero-based within the bitmap (store block 1+bitmapPage).
    // Compare separate, stable snapshots. The caller must serialize this
    // check with publication, supply the last trusted state, and write the
    // corresponding payload before allowing any new bit to become durable.
    bool permitsBitmapChange(uint64_t bitmapPage, const void *oldData, const void *newData,
                             size_t length) const {
        if (!valid_ || !oldData || !newData || length != kBitmapBytes ||
            bitmapPage >= kDisk/kBitmapWidth) return false;
        const auto a = reinterpret_cast<uintptr_t>(oldData);
        const auto b = reinterpret_cast<uintptr_t>(newData);
        if ((a > b ? a-b : b-a) < length) return false;
        const auto *before = static_cast<const uint8_t *>(oldData);
        const auto *after = static_cast<const uint8_t *>(newData);
        size_t lo = length, hi = 0;
        for (size_t i = 0; i < length; ++i) {
            if (before[i] == after[i]) continue;
            if (before[i] & ~after[i]) return false;
            if (lo == length) lo = i;
            hi = i+1;
        }
        if (lo == length) return true;
        const uint64_t base = bitmapPage*kBitmapWidth;
        const uint64_t first = base + 8*lo, end = base + 8*hi;
        if (first < kIsc || end > kEnd) return false;
        if (end <= kMain) return true;
        return protectedBitsUnchanged(entries_[0], base, first, end, before, after) &&
               protectedBitsUnchanged(entries_[1], base, first, end, before, after);
    }
};
} // namespace iceland_volume
