// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// ICESTR01 covers physical pages, including those hidden by the bitmap.
// Value-initialize Store{}, serialize all operations, and retain the pinned
// index in immutable memory for the lifetime of the view. The caller owns
// the separate IO, hash and buffer storage and must revoke on failure.
// No writes, cached verification results or mount decisions here.
#include "IcelandVolumeVerifier.h"

namespace iceland_frozen {
class Store {
    using Stream = iceland_volume::Sha384Stream;
    static constexpr size_t kHeader = 112, kEntry = 56, kPage = 4096;
    static constexpr uint32_t kPages = 32, kTransfer = 28;
    static constexpr size_t kChunk = kPages*kPage;
    static constexpr uint64_t kBlocks = 2393+78381056, kPrimary = (2393+262400)/kPages;
    static constexpr uint64_t kChunks = (kBlocks+kPages-1)/kPages;
    static_assert(kBlocks%kPages == 25, "Unexpected last chunk length");

    const uint8_t *table_;
    size_t entries_;

    static uint32_t le32(const uint8_t *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    static uint64_t le64(const uint8_t *p) {
        return uint64_t(le32(p)) | uint64_t(le32(p+4)) << 32;
    }
    static bool valid(const void *p, size_t n) {
        return p && n && n <= UINTPTR_MAX - reinterpret_cast<uintptr_t>(p);
    }
    static bool overlaps(const void *a, size_t na, const void *b, size_t nb) {
        const auto x = reinterpret_cast<uintptr_t>(a), y = reinterpret_cast<uintptr_t>(b);
        return x <= y ? y-x < na : x-y < nb;
    }
    static bool zeros(const uint8_t *p, size_t n) {
        while (n--) if (*p++) return false;
        return true;
    }
    static bool callbacks(const Stream &sha) {
        return sha.ctx && sha.begin && sha.update && sha.finish;
    }
    static bool matches(const Stream &sha, const uint8_t *p, size_t n, const uint8_t *expected) {
        if (!sha.begin(sha.ctx)) return false;
        while (n) {
            const size_t take = n < kChunk ? n : kChunk;
            if (!sha.update(sha.ctx, p, take)) return false;
            p += take;
            n -= take;
        }
        uint8_t actual[48];
        return sha.finish(sha.ctx, actual) && !memcmp(actual, expected, 48);
    }
    // SHA-384 of 32 and 25 zero pages. Such chunks must be omitted.
    static bool canonical(uint64_t index, const uint8_t *digest) {
        static constexpr uint8_t regular[48] = {
            0xca,0xd1,0x95,0xe7,0xc3,0xf2,0xb2,0x50,0xb3,0x5a,0xc7,0x8b,0x17,0xb7,0xc2,0xf2,
            0x29,0xe1,0x34,0xb8,0x61,0xf2,0xd0,0xbe,0x15,0xb7,0xd9,0x54,0x69,0x71,0xf8,0x5e,
            0xc0,0x40,0x69,0x3e,0x5a,0x22,0x21,0x88,0x79,0x77,0xfd,0xea,0x6f,0x89,0xef,0xee
        };
        static constexpr uint8_t last[48] = {
            0xb9,0x6c,0xf9,0xef,0x8e,0x4e,0xad,0x5e,0xd4,0xab,0xd9,0xaa,0x63,0xea,0x92,0x29,
            0xfb,0xe1,0x3b,0x67,0x79,0xfe,0xad,0x9d,0xe0,0xf0,0xa5,0xfb,0x9e,0x63,0x5b,0x26,
            0xf7,0x17,0xcc,0x69,0xbc,0xac,0xc7,0x6f,0x17,0x64,0xd9,0x28,0x04,0xa9,0xa1,0xb3
        };
        return !zeros(digest, 48) && memcmp(digest, index == kChunks-1 ? last : regular, 48);
    }
    const uint8_t *entry(size_t row) const {
        return table_ + kHeader + row*kEntry;
    }
    size_t lowerBound(uint64_t index) const {
        size_t lo = 0, hi = entries_;
        while (lo < hi) {
            const size_t mid = lo+(hi-lo)/2;
            if (le64(entry(mid)) < index) lo = mid+1;
            else hi = mid;
        }
        return lo;
    }

public:
    // All expected values are supplied independently of the index.
    bool load(const uint8_t *data, size_t size, const uint8_t (&digest)[48],
              const uint8_t (&mapPin)[48], const uint8_t (&container)[16],
              uint64_t generation, uint64_t xid, const Stream &sha) {
        table_ = nullptr;
        entries_ = 0;
        if (!callbacks(sha) || !valid(data, size) || size < kHeader+2*kEntry ||
            size > kHeader+kChunks*kEntry || (size-kHeader)%kEntry ||
            overlaps(data, size, this, sizeof(*this)) || overlaps(data, size, digest, 48) ||
            overlaps(data, size, mapPin, 48) || overlaps(data, size, container, 16) ||
            !generation || !xid || xid == UINT64_MAX || zeros(digest, 48) ||
            zeros(mapPin, 48) || zeros(container, 16)) return false;
        const size_t count = (size-kHeader)/kEntry;
        if (memcmp(data, "ICESTR01", 8) || le32(data+8) != 1 || le32(data+12) != kPages ||
            le64(data+16) != kBlocks || le64(data+24) != generation || le64(data+32) != xid ||
            memcmp(data+40, container, 16) || memcmp(data+56, mapPin, 48) || le64(data+104) != count ||
            !matches(sha, data, size, digest)) return false;

        bool primary = false;
        uint64_t previous = 0;
        for (size_t i = 0; i < count; ++i) {
            const auto *row = data+kHeader+i*kEntry;
            const uint64_t index = le64(row);
            if (index >= kChunks || (i ? index <= previous : index != 0) ||
                !canonical(index, row+8)) return false;
            if (index == kPrimary) primary = true;
            previous = index;
        }
        if (!primary) return false;
        table_ = data;
        entries_ = count;
        return true;
    }

    // raw.read must report true only after a complete physical transfer.
    // Supply a private 128 KiB scratch area and count*4096 bytes at dst.
    template<class IO>
    bool read(IO &raw, uint64_t block, uint32_t count, void *dst, void *scratch,
              const Stream &sha) const {
        return readChunks(raw, block, count, dst, scratch, sha, nullptr);
    }

private:
    friend class Session;
    // Only the indexed session can retain the previous transfer in its
    // exclusive scratch buffer. Reauthenticate even on a hit. Never reuse
    // a verdict, a caller's output or unverified DMA contents.
    template<class IO>
    bool readChunks(IO &raw, uint64_t block, uint32_t count, void *dst, void *scratch,
                    const Stream &sha, uint64_t *retained) const {
        if (!table_ || !callbacks(sha) || !count || block >= kBlocks || count > kBlocks-block)
            return false;
        const size_t bytes = size_t(count)*kPage, size = kHeader+entries_*kEntry;
        if (bytes/kPage != count || !valid(dst, bytes) || !valid(scratch, kChunk) ||
            overlaps(dst, bytes, scratch, kChunk) || overlaps(dst, bytes, table_, size) ||
            overlaps(scratch, kChunk, table_, size) || overlaps(dst, bytes, this, sizeof(*this)) ||
            overlaps(scratch, kChunk, this, sizeof(*this))) return false;

        auto *out = static_cast<uint8_t *>(dst);
        auto *buf = static_cast<uint8_t *>(scratch);
        size_t copied = 0, row = lowerBound(block/kPages);
        auto fail = [&]() {
            memset(buf, 0, kChunk);
            if (copied) memset(out, 0, copied);
            return false;
        };
        while (count) {
            const uint64_t index = block/kPages, start = index*kPages;
            const uint32_t pages = index == kChunks-1 ? kBlocks%kPages : kPages;
            const uint32_t first = pages < kTransfer ? pages : kTransfer;
            if (!retained || *retained != index) {
                if (!raw.read(start, first, buf) ||
                    (first < pages && !raw.read(start+first, pages-first, buf+first*kPage))) return fail();
            }
            if (row < entries_ && le64(entry(row)) == index) {
                if (!matches(sha, buf, pages*kPage, entry(row)+8)) return fail();
                ++row;
            } else if (!zeros(buf, pages*kPage)) return fail();

            if (retained) *retained = index;
            const uint32_t offset = block%kPages;
            const uint32_t take = count < pages-offset ? count : pages-offset;
            memcpy(out+copied, buf+offset*kPage, take*kPage);
            copied += take*kPage;
            count -= take;
            block += take;
        }
        return true;
    }
};
} // namespace iceland_frozen
