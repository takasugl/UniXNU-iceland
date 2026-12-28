// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// OPD2513 unified system disk, before IOMedia publication. The caller must
// serialize access to an immutable store, including its presence bitmap.
// This check never enables writes and never grants root mount authority.
#include "IcelandSystemDisk.h"
#include "IcelandVolumeVerifier.h"
#include "IcelandCheckpoint.h"

namespace iceland_audit {

using namespace iceland_volume;
constexpr size_t kScratch = 32 * persist::kBlock;
static_assert(kCheckpointScratch <= kScratch, "checkpoint requires more scratch memory");

enum class Result : unsigned { Invalid, Map, Before, Contents, After, Complete, Indexed };

template <class Reader> class Disk {
    const persist::Overlay &overlay_;
    Reader &reader_;

public:
    Disk(const persist::Overlay &overlay, Reader &reader) : overlay_(overlay), reader_(reader) {}

    static size_t read(void *ctx, uint64_t page, uint32_t count, void *out) {
        if (!ctx || !out || !count || count > kScratch/persist::kBlock ||
            page >= iceland_system::kPages || count > iceland_system::kPages-page) return 0;
        auto &disk = *static_cast<Disk *>(ctx);
        const auto &layout = disk.overlay_;
        if (!layout.active || !layout.bitmap || layout.header ||
            layout.pages != iceland_system::kPages || layout.generation != 1) return 0;
        // Do not expose stale UFS data from a sparse hole. Contiguous
        // allocated runs are read in one bounded operation.
        auto *p = static_cast<uint8_t *>(out);
        for (uint32_t i = 0; i < count;) {
            const bool present = layout.has(page+i);
            uint32_t n = 1;
            while (i+n < count && bool(layout.has(page+i+n)) == present) ++n;
            auto *target = p + i*persist::kBlock;
            if (present) {
                if (!disk.reader_.read(iceland_system::kPayload+page+i, n, target)) return 0;
            } else {
                memset(target, 0, n*persist::kBlock);
            }
            i += n;
        }
        return count*persist::kBlock;
    }

    static bool single(void *ctx, uint64_t page, uint8_t *out) {
        return read(ctx, page, 1, out) == persist::kBlock;
    }
};

struct Pinned {
    const Sha384Stream &sha;
    const uint8_t *expected;
    static bool match(void *ctx, const uint8_t *data, size_t n) {
        auto &self = *static_cast<Pinned *>(ctx);
        const auto &s = self.sha;
        uint8_t digest[48];
        if (!s.begin(s.ctx)) return false;
        while (n) {
            const size_t part = n < kScratch ? n : kScratch;
            if (!s.update(s.ctx, data, part)) return false;
            n -= part;
            data += part;
        }
        return s.finish(s.ctx, digest) && !memcmp(digest, self.expected, sizeof(digest));
    }
};

template <class Reader>
Result check(const iceland_system::Window &window, const persist::Overlay &layout, Reader &reader,
             const uint8_t *data, size_t length, const uint8_t (&pin)[48],
             const Sha384Stream &sha, void *scratch, size_t scratchBytes, Snapshot *result = nullptr) {
    if (result) *result = {};
    if (!window.opened || !window.ready || !window.installed || window.installed > layout.present ||
        layout.present > iceland_system::kMaxPresent || !scratch || scratchBytes != kScratch ||
        !sha.begin || !sha.update || !sha.finish) return Result::Invalid;
    Pinned trusted{sha, pin};
    VolumeMap map;
    if (!map.load(data, length, Pinned::match, &trusted)) return Result::Map;
    Disk<Reader> disk(layout, reader);
    Snapshot before{}, after{};
    if (!checkpointMatches(map, Disk<Reader>::single, &disk, scratch, scratchBytes, nullptr, &before))
        return Result::Before;
    if (!VolumeVerifier::verify(data, length, pin, sizeof(pin), sha, Disk<Reader>::read,
                                &disk, scratch, scratchBytes, iceland_system::kPayload)) return Result::Contents;
    if (!checkpointMatches(map, Disk<Reader>::single, &disk, scratch, scratchBytes, nullptr, &after) ||
        !sameSnapshot(before, after)) return Result::After;
    if (result) *result = after;
    return Result::Complete;
}

} // namespace iceland_audit
