// SPDX-License-Identifier: GPL-2.0+
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#define SHA256 CC_SHA256
#else
#include <openssl/sha.h>
#endif

typedef uint8_t u8;
typedef uint64_t u64;
typedef unsigned long ulong;
#define CHAIN_PAGE 4096
#define CHUNKSZ_SHA256 65536
struct blk_desc { unsigned blksz; };
static u8 ice_pair_sha[78][32], data[78][32*4096], scratch[32*4096];
static int count, fail = -1;
static void sha256_csum_wd(u8 *p, ulong len, u8 *out, int chunk)
{
    (void)chunk;
    SHA256(p, len, out);
}
static ulong blk_dread(struct blk_desc *dev, u64 start, ulong n, void *dst)
{
    if (!dev || count >= 78 || count == fail) return 0;
    const u64 pages[] = {2624, 264768, 78383424};
    u64 page = count < 75 ? (u64)count * 32 : pages[count-75];
    if (start != 45801216 + page || n != (count == 77 ? 25 : 32)) return 0;
    memcpy(dst, data[count++], n*4096);
    return n;
}
#include "IcelandFrozenGate.h"
int main(void)
{
    struct blk_desc dev = {4096};
    if (fread(ice_pair_sha, sizeof(ice_pair_sha), 1, stdin) != 1) return 2;
    if (fread(data, sizeof(data)-7*4096, 1, stdin) != 1 || getchar() != EOF) return 2;
    if (ice_pair_probe(&dev, 45801215, 78643200, scratch, sizeof(scratch)) ||
        ice_pair_probe(&dev, 45801216, 78643199, scratch, sizeof(scratch)) ||
        ice_pair_probe(&dev, 45801216, 78643200, scratch, sizeof(scratch)-1) || count) return 3;
    if (!ice_pair_probe(&dev, 45801216, 78643200, scratch, sizeof(scratch))) return 1;
    if (count != 78) return 3;
    for (fail = 0; fail < 78; fail += 7) {
        count = 0;
        if (ice_pair_probe(&dev, 45801216, 78643200, scratch, sizeof(scratch)) || count != fail)
            return 3;
    }
    return 0;
}
