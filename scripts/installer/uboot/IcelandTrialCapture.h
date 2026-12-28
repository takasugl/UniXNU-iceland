// SPDX-License-Identifier: BSD-2-Clause-Patent
// All state is owned by the same hardware lock as the UFS reader.
static void ice_log_init_locked(void)
{
    if (ice_log_checked || !ice_log_geometry()) return;
    ice_log_checked = true;
    for (unsigned i = 0; i < 2; ++i) {
        if (opd_ufs_read10(ICE_LOG_BASE + i * ICE_LOG_COUNT, ICE_LOG_COUNT, ice_log_bytes)) return;
        for (size_t j = 0; j < ICE_LOG_SIZE; ++j)
            if (ice_log_bytes[j]) return;
    }
    ice_log_enabled = true;
}

static uint32_t ice_log_crc(const uint8_t *p, size_t n)
{
    uint32_t v = ~0U;
    while (n--) {
        v ^= *p++;
        for (unsigned k = 0; k < 8; ++k)
            v = (v >> 1) ^ ((v & 1U) ? 0xedb88320U : 0U);
    }
    return ~v;
}

// A partial transfer invalidates only the newer bank. The host validates the
// entire record, including padding, and never associates another run's data.
static __attribute__((noinline)) void ice_log_save_locked(unsigned reason)
{
    if (!ice_log_enabled || !ice_log_geometry() || ice_log_seq >= 64 ||
        !opd_utrl_configured || !opd_dma_va || !(opd_rd(OPD_REG_HCE) & 1U) ||
        !(opd_rd(OPD_REG_HCS) & OPD_HCS_DP) || (opd_rd(OPD_REG_MEM_CFG) & 1U) ||
        !(opd_rd(OPD_REG_UTRLRSR) & 1U) || opd_rd(OPD_REG_UTRLDBR) ||
        (((uint64_t)opd_rd(OPD_REG_UTRLBAU) << 32) | opd_rd(OPD_REG_UTRLBA)) !=
            OPD_DMA_PHYS_BASE + OPD_DMA_UTRL_OFF) return;
    const uint32_t at = ICE_LOG_BASE + (ice_log_seq & 1U) * ICE_LOG_COUNT;
    uint8_t cmd[10] = {0x2a, 8, 0, 0, 0, 0, 0, 0, ICE_LOG_COUNT, 0};
    opd_put_be32(cmd + 2, at);
    if (!ice_log_command(0, cmd, 10, 1, OPD_DMA_DATA_OFF, ICE_LOG_SIZE)) return;
    uint8_t *b = ice_log_bytes;
    opd_io_zero(b, ICE_LOG_SIZE);
    bcopy("ICETR021", b, 8);
    bcopy(ice_log_token, b+8, 16);
    opd_put_be32(b+24, ice_log_seq+1);
    opd_put_be32(b+28, reason);
    opd_put_be32(b+32, (uint32_t)(ice_log_pages >> 32));
    opd_put_be32(b+36, (uint32_t)ice_log_pages);
    // Leave elapsed time in the ring so that later snapshots retain the
    // timing of the audit even after the two rotating records are reused.
    if (reason == 1) ice_command_ticks = ice_copy_ticks = 0;
    char stamp[160];
    snprintf(stamp, sizeof(stamp), "\n[trial] ms=%llu event=%u GiB=%u command_ms=%llu copy_ms=%llu\n",
             (unsigned long long)ice_log_millis(), reason, (unsigned)(ice_log_pages >> 18),
             (unsigned long long)ice_read_ms(ice_command_ticks),
             (unsigned long long)ice_read_ms(ice_copy_ticks));
    opd_log_str(stamp);
    uint64_t total = __atomic_load_n(&opd_ring_total, __ATOMIC_ACQUIRE);
    uint32_t size = total > ICE_LOG_SIZE-48U ? ICE_LOG_SIZE-48U : (uint32_t)total;
    opd_put_be32(b+40, size);
    for (uint32_t i = 0; i < size; ++i)
        b[44+i] = (uint8_t)opd_ring[(total-size+i) & (OPD_RING_SIZE-1U)];
    opd_put_be32(b+ICE_LOG_SIZE-4, ice_log_crc(b, ICE_LOG_SIZE-4));
    opd_io_copy_to((volatile uint8_t *)(opd_dma_va + OPD_DMA_DATA_OFF), b, ICE_LOG_SIZE);
    if (opd_ufs_scsi(0, cmd, 10, 1, OPD_DMA_DATA_OFF, ICE_LOG_SIZE)) {
        ice_log_enabled = false;
        return;
    }
    ++ice_log_seq;
    // Preserve terminal records even if a subsequent reset callback runs.
    if (reason >= 4 && reason <= 7) ice_log_enabled = false;
}

// Never steal a busy controller, recurse, reconfigure it from panic, or
// attempt an unbounded lock acquisition on a stopped CPU.
static __attribute__((noinline)) void ice_log_event(unsigned reason)
{
    if (__atomic_test_and_set(&opd_ufs_hw_lock, __ATOMIC_ACQUIRE)) return;
    ice_log_save_locked(reason);
    opd_hw_release();
}

// Unique dependency of the opt-in diagnostic archive and mount chain.
// It cannot issue arbitrary commands. Never wait on another CPU doing I/O.
void iceland_trial_stage(unsigned reason);
void iceland_trial_stage(unsigned reason)
{
    static uint64_t recorded;
    if (reason != 3 && (reason < 8 || reason > 45)) return;
    if (__atomic_test_and_set(&opd_ufs_hw_lock, __ATOMIC_ACQUIRE)) return;
    const uint64_t bit = 1ULL << reason;
    if (!(recorded & bit) && ice_log_seq < 63) {
        uint32_t prior = ice_log_seq;
        ice_log_save_locked(reason);
        if (ice_log_seq != prior) recorded |= bit;
    }
    opd_hw_release();
}

static void ice_log_progress_locked(uint32_t count)
{
    uint64_t prev = ice_log_pages;
    ice_log_pages += count;
    // Count successful lower-layer reads, not logical volume coverage.
    if (ice_log_seq < 56 && (prev >> 18) != (ice_log_pages >> 18))
        ice_log_save_locked(2);
}
