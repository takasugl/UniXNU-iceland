// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// OPD2513 only. Matches Erhai 0.16 image/system_disk.py and uses UniXNU's
// PersistOverlay.h/DirectDisk.h unmodified. A format check does not verify
// the OS, its seal or any volume's manifest. All offsets here are 4 KiB LBAs.
#include "PersistOverlay.h"

namespace iceland_system {
constexpr uint64_t kFirst = 45801216, kLast = 124444415;
constexpr uint64_t kPages = 78381056, kPayload = 1 + kPages / 32768;
constexpr uint64_t kBlocks = kPayload + kPages;
constexpr uint64_t kIsc = 256, kMain = kIsc + 262144, kEnd = kPages - 256;
// Only three GPT pages are present outside the containers. Each container
// must have its NXSB. The installer count is a lower bound after writes.
constexpr uint64_t kMinPresent = 3 + 2, kMaxPresent = 3 + kEnd - kIsc;
static_assert(persist::kBlock == 4096 && persist::kHeaderBytes == 64 && kPages % 32768 == 0,
              "Unexpected store geometry");
static_assert(kLast - kFirst + 1 == 300ULL * 262144 && kPages == 299ULL * 262144 &&
              kLast - kFirst + 1 - kBlocks >= 712ULL * 256, "Insufficient maintenance space");

// SHA-256("SHNGSEED2" || little-endian logical bytes). No data extents.
constexpr uint8_t kIdentity[32] = {
    0xd2,0xc9,0x1c,0x1a,0x23,0x6c,0x87,0x29,0xc2,0xfd,0xb2,0x24,0x58,0xdb,0xff,0xee,
    0x93,0x1c,0x94,0x69,0x13,0x7e,0x18,0x69,0x15,0x5c,0x67,0xba,0x2f,0x1c,0xce,0x77
};

inline bool emptySeed(const uint8_t *seed, uint64_t length)
{
    return seed && length == 32 && !memcmp(seed, "DBRDISK1", 8) && persist::get32(seed+8) == 1 &&
           persist::get32(seed+12) == 4096 && persist::get64(seed+16) == kPages*4096 &&
           !persist::get64(seed+24);
}

inline uint32_t extensionCrc(const uint8_t *h)
{
    uint8_t covered[120];
    memcpy(covered, h, 60);
    memcpy(covered+60, h+64, 60);
    return persist::crc32(covered, sizeof(covered));
}

inline bool zeros(const uint8_t *p, size_t n)
{
    while (n--) if (*p++) return false;
    return true;
}

inline bool container(const uint8_t *block, uint64_t pages)
{
    if (memcmp(block+32, "NXSB", 4) || persist::get32(block+36) != 4096 ||
        persist::get64(block+40) != pages) return false;
    // APFS Fletcher-64 over the 1022 little-endian words after the checksum.
    constexpr uint64_t mod = 0xffffffffULL;
    uint64_t a = 0, b = 0;
    for (unsigned i = 8; i < 4096; i += 4) {
        a += persist::get32(block+i);
        b += a;
    }
    uint64_t first = mod - ((a+b) % mod);
    return persist::get32(block) == first && persist::get32(block+4) == mod - ((a+first) % mod);
}

struct Window {
    bool opened, ready;
    uint64_t installed;

    bool open(uint64_t first, uint64_t last, uint64_t blocks, uint64_t logical, const uint8_t *seed)
    {
        if (opened || first != kFirst || last != kLast || blocks != kBlocks ||
            logical != kPages*4096 || !seed || memcmp(seed, kIdentity, 32)) return false;
        opened = true;
        return true;
    }

    bool header(const void *data)
    {
        const auto *h = static_cast<const uint8_t *>(data);
        uint64_t gen;
        if (!opened || ready || installed || !h || persist::checkHeader(h, kPages, kIdentity, &gen) ||
            gen != 1 || memcmp(h+64, "SHNGEXT1", 8) || persist::get32(h+72) != 5 ||
            persist::get32(h+76) || !zeros(h+88, 36) || persist::get32(h+124) != extensionCrc(h) ||
            !zeros(h+128, 4096-128)) return false;
        uint64_t initial = persist::get64(h+80);
        if (initial < kMinPresent || initial > kMaxPresent) return false;
        installed = initial;
        return true;
    }

    bool permits(uint64_t block, uint32_t count, bool write) const
    {
        if (!opened || !count || block >= kBlocks || count > kBlocks - block) return false;
        if (!block) return !installed && !write && count == 1;
        if (!installed) return false;
        if (!write) return true;
        if (!ready) return false;
        if (block < kPayload) return count == 1;
        // Neither GPT nor the two one-MiB disk margins may be modified.
        uint64_t page = block - kPayload;
        return page >= kIsc && page < kEnd && count <= kEnd - page;
    }

    template <class Reader>
    bool resume(const persist::Overlay &disk, bool direct, unsigned state, unsigned before,
                unsigned after, Reader &io, uint8_t *scratch)
    {
        if (ready || !opened || !installed || !direct || state != 2 || before != 1 || after != 1 ||
            !disk.active || disk.readOnly || disk.header || disk.generation != 1 ||
            disk.pages != kPages || !disk.bitmap || disk.present < installed ||
            disk.present > kMaxPresent || !scratch) return false;

        // The fixed, reproducible inner GPT has exactly three nonzero pages.
        // CRCs include both 512-byte headers, the PMBR and both copies of the
        // two partition entries, including their deterministic GUIDs.
        const auto load = [&](uint64_t page) {
            return disk.has(page) && io.read(kPayload+page, 1, scratch);
        };
        if (!load(0) || persist::crc32(scratch, 4096) != 0xe5cf5446 ||
            !load(kPages-5) || persist::crc32(scratch, 4096) != 0x737e203d ||
            !load(kPages-1) || persist::crc32(scratch, 4096) != 0x402011cb) return false;
        // The sparse installer leaves all other margin bits clear and the
        // device never allows writes there. Ignore stale physical bytes.
        for (uint64_t i = 1; i < kIsc; ++i)
            if (disk.has(i)) return false;
        for (uint64_t i = kEnd; i < kPages-1; ++i)
            if (i != kPages-5 && disk.has(i)) return false;
        if (!load(kIsc) || !container(scratch, kMain-kIsc) ||
            !load(kMain) || !container(scratch, kEnd-kMain)) return false;
        ready = true;
        return true;
    }
};
} // namespace iceland_system

extern "C" bool iceland_system_resume(const persist::Overlay &, bool, unsigned, unsigned,
                                      unsigned, uint8_t *);
