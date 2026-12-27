// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "IcelandFrozenPayload.h"

// Exactly one import before attachStore. On success the single boot-time
// allocation is retained until shutdown, even after revocation. This keeps
// in-flight audit readers independent of the loader's payload release.
extern "C" int iceland_import_frozen_seed(const uint8_t *memory, uint64_t length)
{
    constexpr size_t proof = frozenMapSize + frozenSize;
    constexpr size_t size = proof + iceland_audit::kScratch;
    if (!memory || length != iceland_frozen::transportSize(proof)) return 0;
    auto *owned = static_cast<uint8_t *>(IOMallocZero(size));
    if (!owned) return 0;
    FrozenHash hash{};
    iceland_ufs_io_lock();
    const bool ok = !frozenScratch && iceland_frozen::copyProof(memory, length, owned,
        frozenMapSize, frozenSize, iceland_audit_pin, frozenDigest, hash.stream());
    if (ok) {
        iceland_audit_map = owned;
        frozenTable = owned + frozenMapSize;
        frozenScratch = owned + proof;
    } else frozen.revoke();
    iceland_ufs_io_unlock();
    if (!ok) IOFree(owned, size);
    return ok ? 1 : 0;
}
