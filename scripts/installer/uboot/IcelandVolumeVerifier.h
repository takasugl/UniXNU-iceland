// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Read-only ICEMAP01 content check. No mount authority or device access.
// The pin must come from a trusted source independent of the map and disk.
// Freeze both inputs for this call and separately establish that the live
// APFS checkpoint still maps the same protected volumes and allocations.
#include "IcelandVolumeMap.h"

namespace iceland_volume {

struct Sha384Stream {
    void *ctx;
    bool (*begin)(void *);
    bool (*update)(void *, const uint8_t *, size_t);
    bool (*finish)(void *, uint8_t digest[48]);
};

class VolumeVerifier {
public:
    // Reads absolute 4 KiB logical disk pages, including zeros for holes.
    // Return the actual byte count. A short read always fails the check.
    using Read = size_t (*)(void *ctx, uint64_t firstDiskPage, uint32_t count, void *dst);

private:
    static constexpr uint64_t kMain = 262400, kEnd = 78380800;
    static constexpr size_t kPage = 4096, kBatch = 1024, kPin = 48;
    static constexpr size_t kHeader = 32, kDescriptor = 56, kEntry = kDescriptor+kPin, kSpan = 16;

    struct Pin {
        const Sha384Stream &sha;
        const uint8_t *expected;
    };

    static bool validBuffer(const void *p, size_t n) {
        return p && n && n <= UINTPTR_MAX - reinterpret_cast<uintptr_t>(p);
    }
    static bool overlaps(const void *a, size_t na, const void *b, size_t nb) {
        const auto x = reinterpret_cast<uintptr_t>(a), y = reinterpret_cast<uintptr_t>(b);
        return x <= y ? y-x < na : x-y < nb;
    }
    static bool append(const Sha384Stream &sha, const uint8_t *bytes, size_t n) {
        while (n) {
            const size_t take = n > kPage*kBatch ? kPage*kBatch : n;
            if (!sha.update(sha.ctx, bytes, take)) return false;
            bytes += take;
            n -= take;
        }
        return true;
    }
    static bool matches(const Sha384Stream &sha, const uint8_t *expected) {
        uint8_t actual[kPin];
        return sha.finish(sha.ctx, actual) && !memcmp(actual, expected, kPin);
    }
    static bool checkMap(void *context, const uint8_t *data, size_t n) {
        const auto &pin = *static_cast<Pin *>(context);
        return pin.sha.begin(pin.sha.ctx) && append(pin.sha, data, n) && matches(pin.sha, pin.expected);
    }

public:
    // The caller owns the scratch area and the hash state. Both must be
    // separate from the inputs. Each begin() must reset all hash state.
    // No retained pointers or partial success when a volume check fails.
    // A nonzero payload offset opts into physical 32-page groups for the
    // immutable boot audit. This reader must permit adjacent logical pages
    // within the main container and synthesize zeroes for sparse holes.
    static bool verify(const void *mapData, size_t mapSize, const uint8_t *trustedPin, size_t pinSize,
                       const Sha384Stream &sha, Read read, void *readCtx, void *scratch, size_t scratchBytes,
                       uint64_t payloadPages = 0) {
        if ((payloadPages && scratchBytes != 32*kPage) || !read || !sha.begin || !sha.update || !sha.finish ||
            pinSize != kPin || scratchBytes < kPage || !validBuffer(scratch, scratchBytes) ||
            !validBuffer(mapData, mapSize) || !validBuffer(trustedPin, pinSize) ||
            overlaps(mapData, mapSize, trustedPin, pinSize) ||
            overlaps(scratch, scratchBytes, mapData, mapSize) ||
            overlaps(scratch, scratchBytes, trustedPin, pinSize)) return false;

        VolumeMap map;
        Pin pin{sha, trustedPin};
        if (!map.load(mapData, mapSize, checkMap, &pin)) return false;
        const auto *raw = static_cast<const uint8_t *>(mapData);
        const auto *buffer = static_cast<const uint8_t *>(scratch);
        const size_t chunk = scratchBytes/kPage > kBatch ? kBatch : scratchBytes/kPage;
        size_t offset = kHeader;
        for (uint32_t slot = 0; slot <= 2; slot += 2) {
            VolumeInfo v;
            if (!map.volume(slot, v) || offset > mapSize || mapSize-offset < kEntry ||
                v.range_count > (mapSize-offset-kEntry)/kSpan) return false;
            const size_t tableSize = size_t(v.range_count)*kSpan;
            // Exact Python entry() digest: common header, little-endian
            // descriptor, range table (skipping the digest), then content.
            if (!sha.begin(sha.ctx) || !append(sha, raw, kHeader) ||
                !append(sha, raw+offset, kDescriptor) ||
                !append(sha, raw+offset+kEntry, tableSize)) return false;
            offset += kEntry + tableSize;
            // Scope the window to this volume. Checkpoints and subsequent
            // verifications always fetch their own bytes from the reader.
            uint64_t base = 0, end = 0;
            for (uint64_t i = 0; i < v.range_count; ++i) {
                Range run;
                if (!map.range(slot, i, run) || run.start <= kMain || run.start >= kEnd ||
                    !run.count || run.count > kEnd-run.start) return false;
                while (run.count) {
                    if (run.start >= end) {
                        base = run.start;
                        end = base + (run.count > chunk ? chunk : run.count);
                        if (payloadPages) {
                            base -= (base + payloadPages%chunk)%chunk;
                            end = base + chunk;
                            if (base <= kMain) base = kMain+1;
                            if (end > kEnd) end = kEnd;
                        }
                        const uint32_t pages = uint32_t(end-base);
                        if (read(readCtx, base, pages, scratch) != pages*kPage) return false;
                    }
                    // Ranges are disjoint and sorted. Skip all unclaimed bytes.
                    if (run.start < base) return false;
                    const uint64_t take = run.count < end-run.start ? run.count : end-run.start;
                    if (!sha.update(sha.ctx, buffer+(run.start-base)*kPage, take*kPage)) return false;
                    run.start += take;
                    run.count -= take;
                }
            }
            if (!matches(sha, v.digest)) return false;
        }
        return offset == mapSize;
    }
};
} // namespace iceland_volume
