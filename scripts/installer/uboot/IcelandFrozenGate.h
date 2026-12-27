// SPDX-License-Identifier: GPL-2.0+
#pragma once
// Preflight for an immutable OPD2513 trial. The loader already pins the
// exact compressed and uncompressed payload. Check the matching store
// header, bitmap, both GPT copies and two container headers before reuse of
// the input buffer. Never take offsets or lengths from unauthenticated media.
// This is an early rejection filter. All later authenticated reads and root
// checks remain mandatory. No boot authorization or writable device API.
static int ice_pair_probe(struct blk_desc *dev, u64 start, u64 pages, u8 *scratch, ulong size)
{
    const u64 extra[] = {2624, 264768, 78383424};
    u8 digest[32];

    if (!dev || !scratch || CHAIN_PAGE != 4096 || dev->blksz != CHAIN_PAGE ||
        size < 32 * CHAIN_PAGE || start != 45801216ULL || pages != 78643200ULL ||
        sizeof(ice_pair_sha) != 78 * 32)
        return 0;
    for (unsigned i = 0; i < 78; ++i) {
        const ulong n = i == 77 ? 25 : 32;
        const u64 block = i < 75 ? (u64)i * 32 : extra[i - 75];

        if (block + n > 78383449ULL || blk_dread(dev, start + block, n, scratch) != n)
            return 0;
        sha256_csum_wd(scratch, n * CHAIN_PAGE, digest, CHUNKSZ_SHA256);
        if (memcmp(digest, ice_pair_sha[i], sizeof(digest)))
            return 0;
    }
    return 1;
}
