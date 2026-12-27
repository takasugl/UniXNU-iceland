// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// DarwinBoot keeps this one-extent transport packed. Only the inner,
// empty 32-byte seed may reach the sparse disk importer. Copy the proof
// before XNU can release the original pages.
#include "IcelandBootAudit.h"

namespace iceland_frozen {
constexpr size_t transportSize(size_t proof) {
    return 48 + ((32 + proof + 4095) & ~size_t(4095));
}

inline bool copyProof(const uint8_t *packed, uint64_t bytes, uint8_t *copy,
                      size_t mapSize, size_t indexSize, const uint8_t (&mapPin)[48],
                      const uint8_t (&indexPin)[48], const iceland_volume::Sha384Stream &sha) {
    if (!packed || !copy || !sha.begin || !sha.update || !sha.finish ||
        mapSize < 272 || mapSize > 240+(32u<<20) || indexSize < 224 || indexSize > 137171160 ||
        bytes != transportSize(mapSize+indexSize)) return false;
    const size_t proof = mapSize+indexSize;
    const auto a = reinterpret_cast<uintptr_t>(packed), b = reinterpret_cast<uintptr_t>(copy);
    if (bytes > UINTPTR_MAX-a || proof > UINTPTR_MAX-b ||
        (a > b ? a-b < proof : b-a < bytes)) return false;
    if (!iceland_system::emptySeed(packed+48, 32) || memcmp(packed, packed+48, 24) ||
        persist::get64(packed+24) != 1 || persist::get64(packed+32) ||
        persist::get64(packed+40) != bytes-48 ||
        !iceland_system::zeros(packed+80+proof, bytes-80-proof)) return false;
    memcpy(copy, packed+80, proof);
    iceland_audit::Pinned map{sha,mapPin}, index{sha,indexPin};
    if (iceland_audit::Pinned::match(&map, copy, mapSize) &&
        iceland_audit::Pinned::match(&index, copy+mapSize, indexSize)) return true;
    memset(copy, 0, proof);
    return false;
}
} // namespace iceland_frozen
