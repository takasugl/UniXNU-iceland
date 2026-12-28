// SPDX-License-Identifier: BSD-2-Clause-Patent
// Opt-in OPD2513 diagnostic profile only. The ordinary RAM trial excludes this file.
// Leave the legacy 512 KiB console and 64 KiB panic at the front of rawdump intact.
#define ICE_LOG_BASE (OPD_LOG_FIRST_LBA + 256U)
#define ICE_LOG_COUNT 28U
#define ICE_LOG_SIZE (ICE_LOG_COUNT * OPD_SECTOR_SIZE)
_Static_assert(OPD_LOG_FIRST_LBA == 49736 && OPD_RAWDUMP_LAST_LBA == 115271 &&
               OPD_SECTOR_SIZE == 4096 && OPD_MAX_XFER_SECS == ICE_LOG_COUNT &&
               256U + 2U * ICE_LOG_COUNT <= OPD_LOG_MAX_SECTORS, "unexpected log geometry");

static bool ice_log_enabled;
static bool ice_log_checked;
static uint32_t ice_log_seq;
static uint64_t ice_log_pages;
static uint8_t ice_log_bytes[ICE_LOG_SIZE] __attribute__((aligned(8)));

static bool ice_log_geometry(void)
{
    return opd_gpt_verified && opd_unixnu_verified &&
           opd_unixnu_first_lba == 45801216 && opd_unixnu_last_lba == 124444415 &&
           opd_unixnu_sectors == 78643200;
}

// Fixed-size WRITE(10) with FUA on LUN 0, exact slot and no retry or cache sync.
// Original read allow-list is mandatory for every non-write request.
static __attribute__((noinline)) bool
ice_log_command(uint8_t lun, const uint8_t *cmd, size_t n, uint32_t dir, uint32_t off, uint32_t len)
{
    if (dir != 1) return ice_diag_command(lun, cmd, n, dir, off, len);
    if (!ice_log_enabled || !ice_log_geometry() || !cmd || n != 10 || lun != 0 ||
        off != OPD_DMA_DATA_OFF || len != ICE_LOG_SIZE || ice_log_seq >= 64) return false;
    const uint32_t at = ICE_LOG_BASE + (ice_log_seq & 1U) * ICE_LOG_COUNT;
    return cmd[0] == 0x2a && cmd[1] == 8 && opd_be32(cmd+2) == at &&
           !cmd[6] && !cmd[7] && cmd[8] == ICE_LOG_COUNT && !cmd[9];
}
