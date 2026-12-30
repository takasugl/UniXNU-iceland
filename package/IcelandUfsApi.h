// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef ICELAND_UFS_API_H
#define ICELAND_UFS_API_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verified SM8850P UFS 4.1 low-level primitives provided by pexpert/arm/pe_kprintf.c */
int  opd_ufs_unixnu_init(uint64_t *out_first_lba, uint64_t *out_last_lba);
void opd_ufs_unixnu_set_data_min_rel_lba(uint64_t min_rel_lba);
int  opd_ufs_set_fast_dma(void *va, uint64_t pa, uint32_t bytes);
void *opd_ufs_get_fast_buf(uint32_t *out_max_secs);
int  opd_ufs_mq_configure(void *ucd_va, uint64_t ucd_pa,
                          void * const *slot_vas, const uint64_t *slot_pas,
                          uint32_t slots, uint32_t slot_bytes,
                          void (*wait_cb)(uint32_t slot, uint32_t hw_bit));
int  opd_ufs_mq_read(uint32_t slot, uint64_t rel_lba, uint32_t sectors, void *dst);
int  opd_ufs_mq_write(uint32_t slot, uint64_t rel_lba, uint32_t sectors, const void *src, int fua);
int  opd_ufs_mq_probe_coherent(const void *ref_sector0);
void opd_ufs_mq_set_coherent(int coherent);
int  opd_ufs_recover(void);
void opd_ufs_irq_set_enabled(int enabled);
uint32_t opd_ufs_irq_handle(void);
int  opd_ufs_slot_busy(uint32_t hw_bit);
int  opd_ufs_probe_gear(char *out, size_t out_sz);
int  opd_ufs_unixnu_read(uint64_t rel_lba, uint32_t sectors, void *dst);
int  opd_ufs_unixnu_write(uint64_t rel_lba, uint32_t sectors, const void *src, int fua);
int  opd_ufs_unixnu_sync(void);
int  opd_ufs_unixnu_gpt_check(void);
void opd2513_ufs_heartbeat_flush(const char *tag);
void opd2513_psci_reset_now(const char *reason);
void opd2513_log_putc(char c);

/* Shared serialization & multi-slot pool between IcelandUfsWindow, NativeRamBlock, and periodic log flush */
void iceland_ufs_io_lock(void);
void iceland_ufs_io_unlock(void);
int  iceland_ufs_mq_acquire(uint8_t **out_slot_va, uint32_t *out_max_secs);
void iceland_ufs_mq_release(int slot);
int  iceland_ufs_mq_read_unixnu(int slot, uint64_t rel_lba, uint32_t sectors, void *dst);
int  iceland_ufs_mq_write_unixnu(int slot, uint64_t rel_lba, uint32_t sectors, const void *src, int fua);

/* Late-registration hooks (IOBlockStorageDevice.cpp / IcelandUfs.cpp / NativeRamBlock.cpp) */
struct IcelandWindowSpec {
    char     name[32];
    char     volume_uuid[37];
    uint64_t offset_bytes;
    uint64_t size_bytes;
    uint8_t  image_sha256[32];
    uint32_t writable;
    uint32_t block_size;
};

#ifdef __cplusplus
class IOService;
class OSMetaClass;

const OSMetaClass *native_source_storage_parent(void);
IOService *iceland_create_ufs_window(const struct IcelandWindowSpec *spec, IOService *provider);
int iceland_ufs_window_authenticates(IOService *service, const char *uuid, uint8_t manifest_sha384[48]);
IOService *iceland_create_ram_block(IOService *provider);
#endif

#ifdef __cplusplus
}
#endif

#endif /* ICELAND_UFS_API_H */
