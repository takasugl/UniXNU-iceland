// SPDX-License-Identifier: BSD-2-Clause-Patent
// OnePlus Pad 3 Pro (OPD2513 / iceland) macOS 27.3 Source Storage & Persistent Overlay Controller.
// Matches IOPlatformExpertDevice via KernelConfigTables (IOClass = NativeUfs, IOMatchCategory = NativeUfsRoot),
// parses SHNGROOT from GPT partition "unixnu" (sda16), late-registers IOBlockStorageDevice/IcelandUfsWindow/
// NativeRamBlock under Apple's prelinked IOStorageFamily, publishes OS/SystemOS/App/Data, provides persistent
// Data overlay hooks into the upper ~283 GiB of unixnu, and runs periodic Core-5 Guardian heartbeat + log flush.
#include <IOKit/IOLib.h>
#include <IOKit/IOBSD.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/crypto/sha2.h>
#include <kern/clock.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <pexpert/pexpert.h>
#include <sys/param.h>
#include <string.h>
#include "IcelandUfsApi.h"

#ifndef ICELAND_OS_VOLUME_UUID
#define ICELAND_OS_VOLUME_UUID "84581E99-85BE-4957-AC53-2947E887B3E4"
#endif
#ifndef ICELAND_OS_IMAGE_SHA256
#define ICELAND_OS_IMAGE_SHA256 "40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70"
#endif
#ifndef ICELAND_SYSTEMOS_VOLUME_UUID
#define ICELAND_SYSTEMOS_VOLUME_UUID "6678E466-2F88-4C56-9408-DC7361BAA0BA"
#endif
#ifndef ICELAND_SYSTEMOS_IMAGE_SHA256
#define ICELAND_SYSTEMOS_IMAGE_SHA256 "14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3"
#endif
#ifndef ICELAND_APP_VOLUME_UUID
#define ICELAND_APP_VOLUME_UUID "F2AEA010-C8EB-4AF8-92A9-4B90781CD668"
#endif
#ifndef ICELAND_APP_IMAGE_SHA256
#define ICELAND_APP_IMAGE_SHA256 "797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1"
#endif

extern "C" {
extern void __GLOBAL__sub_I_IOBlockStorageDevice_cpp(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern void __GLOBAL__sub_I_IcelandUfs_cpp(void)           __asm__("__GLOBAL__sub_I_IcelandUfs.cpp");
extern void __GLOBAL__sub_I_NativeRamBlock_cpp(void)       __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");

/* Expected sizeof(IOBlockStorageDevice) compiled with TARGET_OS_OSX=1 (generated header) */
extern const uint32_t iceland_expected_ioblockstoragedevice_size;
int armcpu_spi_attach(uint32_t, bool, void (*)(void *), void *, uint32_t *, uint64_t *) __attribute__((weak_import));
}

namespace {

constexpr uint32_t kUfsSpiIntid   = 32u + 0x109u; /* SM8850P ufshc@1d84000 GIC SPI 0x109 level-high */
constexpr uint32_t kMqSlots       = 16u;
constexpr uint32_t kMqSlotBytes   = 1024u * 1024u; /* 1 MiB (256 sectors) per slot */
constexpr uint64_t kMqUcdPa       = 0x82A00000ULL; /* 64 KiB = 16 * 4 KiB Normal-WB UCDs (excluded in arm_vm_init.c) */
constexpr uint64_t kMqDataPa      = 0x82B00000ULL; /* 16 MiB = 16 * 1 MiB Normal-WB Data (excluded in arm_vm_init.c) */

static const OSMetaClass *g_storage_parent = nullptr;
static IORWLock *g_ufs_rwlock = nullptr;
static IOLock *g_slot_lock = nullptr;
static uint32_t g_slot_free = 0;
static bool g_mq_active = false;
static uint32_t g_mq_active_slots = 0;
static uint32_t g_mq_slot_secs = 0;
static IOMemoryMap *g_mq_ucd_map = nullptr;
static IOMemoryMap *g_mq_data_map = nullptr;
static uint8_t *g_mq_slot_va[kMqSlots] = {};
static uint64_t g_mq_slot_pa[kMqSlots] = {};
static char g_mq_stat_prefix[128] = "mq=0";
static volatile uint32_t g_slot_wait_ev[kMqSlots] = {};
static volatile uint32_t g_ufs_irq_attached = 0;
static volatile uint64_t g_ufs_irq_count = 0;
static volatile uint32_t g_mq_cur_qd = 0;
static volatile uint32_t g_mq_peak_qd = 0;
static int g_mq_coherent = -1;
static IOService *g_native_ufs_svc = nullptr;

static bool g_storage_started = false;
static uint64_t g_unixnu_first_lba = 0;
static uint64_t g_unixnu_last_lba = 0;
static uint64_t g_unixnu_total_sectors = 0;
static uint64_t g_data_store_rel_lba = 0;
static uint64_t g_data_store_sectors = 0;
static bool g_data_store_open = false;

static thread_call_t g_hb_call = nullptr;
static uint32_t g_hb_ticks = 0;
static uint32_t g_auto_reboot_secs = 0;

static void ufsIrqHandler(void *)
{
    const uint32_t doneMask = opd_ufs_irq_handle();
    __atomic_fetch_add(&g_ufs_irq_count, 1ULL, __ATOMIC_RELAXED);
    uint32_t m = doneMask & ((1u << kMqSlots) - 1u);
    while (m) {
        const uint32_t s = static_cast<uint32_t>(__builtin_ctz(m));
        m &= ~(1u << s);
        thread_wakeup(reinterpret_cast<event_t>(const_cast<uint32_t *>(&g_slot_wait_ev[s])));
    }
}

static void ufsSlotWait(uint32_t slot, uint32_t hw_bit)
{
    if (slot >= kMqSlots) return;
    /* Up to 1000 iterations * 2 ms = 2 seconds safety bound */
    for (unsigned tries = 0; tries < 1000u; ++tries) {
        if (!opd_ufs_slot_busy(hw_bit)) return;
        assert_wait_timeout(reinterpret_cast<event_t>(const_cast<uint32_t *>(&g_slot_wait_ev[slot])),
                            THREAD_UNINT, 2u, NSEC_PER_MSEC);
        __asm__ volatile("dsb sy" ::: "memory");
        if (!opd_ufs_slot_busy(hw_bit)) {
            clear_wait(current_thread(), THREAD_AWAKENED);
            return;
        }
        thread_block(THREAD_CONTINUE_NULL);
    }
}

static bool tryAttachUfsIrq(void)
{
    if (__atomic_load_n(&g_ufs_irq_attached, __ATOMIC_ACQUIRE)) return true;
    if (!armcpu_spi_attach) return false;
    if (armcpu_spi_attach(kUfsSpiIntid, false, ufsIrqHandler, nullptr, nullptr, nullptr) == 0) {
        opd_ufs_irq_set_enabled(1);
        __atomic_store_n(&g_ufs_irq_attached, 1u, __ATOMIC_RELEASE);
        return true;
    }
    return false;
}

static void updateFastDmaStatProp(const char *prefix)
{
    if (!g_native_ufs_svc) return;
    char buf[160];
    snprintf(buf, sizeof(buf), "%s irq=%u(n=%llu) peak_qd=%u coh=%d",
             prefix ? prefix : "mq=16",
             __atomic_load_n(&g_ufs_irq_attached, __ATOMIC_ACQUIRE),
             static_cast<unsigned long long>(__atomic_load_n(&g_ufs_irq_count, __ATOMIC_RELAXED)),
             __atomic_load_n(&g_mq_peak_qd, __ATOMIC_RELAXED),
             g_mq_coherent);
    g_native_ufs_svc->setProperty("IcelandFastDma", buf);
}

static bool parse_hex32(const char *hex, uint8_t out[32])
{
    if (!hex || strlen(hex) != 64) {
        return false;
    }
    for (unsigned i = 0; i < 32; ++i) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p)
{
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static void heartbeat_tick(thread_call_param_t, thread_call_param_t)
{
    g_hb_ticks++;
    uint32_t elapsed = g_hb_ticks;

    // Retry SPI 0x109 IRQ attach once ArmCpu is ready if early attach deferred
    if (g_mq_active && !__atomic_load_n(&g_ufs_irq_attached, __ATOMIC_ACQUIRE)) {
        if (tryAttachUfsIrq()) {
            IOLog("IcelandUfs: late SPI 0x109 (INTID %u) IRQ attached at t=%us\n", kUfsSpiIntid, elapsed);
        }
    }

    // Only flush UFS every 5s and strictly while holding exclusive g_ufs_rwlock so we never
    // race with in-flight multi-slot DMA transactions on UTRL slots 1..16.
    if ((elapsed % 5u) == 0u) {
        if (g_mq_active) {
            updateFastDmaStatProp(g_mq_stat_prefix);
        }
        if (!g_ufs_rwlock || IORWLockTryWrite(g_ufs_rwlock)) {
            char tag[48];
            snprintf(tag, sizeof(tag), "xnu-alive-%us", elapsed);
            opd2513_ufs_heartbeat_flush(tag);
            if (g_ufs_rwlock) {
                IORWLockUnlock(g_ufs_rwlock);
            }
        }
    }

    if (g_auto_reboot_secs > 0 && elapsed >= g_auto_reboot_secs) {
        bool locked = (!g_ufs_rwlock || IORWLockTryWrite(g_ufs_rwlock));
        opd2513_psci_reset_now("auto-reboot-timeout");
        if (locked && g_ufs_rwlock) {
            IORWLockUnlock(g_ufs_rwlock);
        }
        return;
    }

    if (g_hb_call) {
        uint64_t deadline = 0;
        clock_interval_to_deadline(1, kSecondScale, &deadline);
        thread_call_enter_delayed(g_hb_call, deadline);
    }
}

static int verified_volume_query(dev_t device, const char *expectedUUID, uint8_t manifestDigest[48])
{
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSDictionary *properties = OSDictionary::withCapacity(2);
    OSNumber *mjr = OSNumber::withNumber(static_cast<unsigned>(major(static_cast<uint32_t>(device))), 32);
    OSNumber *mnr = OSNumber::withNumber(static_cast<unsigned>(minor(static_cast<uint32_t>(device))), 32);
    if (!matching || !properties || !mjr || !mnr) {
        OSSafeReleaseNULL(mnr);
        OSSafeReleaseNULL(mjr);
        OSSafeReleaseNULL(properties);
        OSSafeReleaseNULL(matching);
        return 0;
    }
    bool ready = properties->setObject(kIOBSDMajorKey, mjr) &&
                 properties->setObject(kIOBSDMinorKey, mnr) &&
                 matching->setObject("IOPropertyMatch", properties);
    mnr->release();
    mjr->release();
    properties->release();
    OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
    matching->release();
    if (!iterator) {
        return 0;
    }
    bool authenticated = false;
    unsigned matches = 0;
    while (OSObject *object = iterator->getNextObject()) {
        IOService *media = OSDynamicCast(IOService, object);
        if (!media) continue;
        if (++matches != 1) {
            authenticated = false;
            break;
        }
        OSString *uuid = OSDynamicCast(OSString, media->getProperty("UUID"));
        if (!uuid || uuid->getLength() != 36 ||
            (expectedUUID && strcmp(expectedUUID, uuid->getCStringNoCopy()) != 0)) {
            continue;
        }
        unsigned depth = 0;
        for (IOService *provider = media; provider && depth < 64; provider = provider->getProvider(), ++depth) {
            int res = iceland_ufs_window_authenticates(provider, uuid->getCStringNoCopy(), manifestDigest);
            if (res >= 0) {
                authenticated = (res == 1);
                break;
            }
        }
    }
    iterator->release();
    if (!authenticated || matches != 1) {
        IOLog("IcelandUfs: verified_volume_query(dev=0x%x, expected=%s) FAILED matches=%u auth=%d\n",
              static_cast<unsigned>(device), expectedUUID ? expectedUUID : "*", matches, authenticated ? 1 : 0);
        if (manifestDigest) bzero(manifestDigest, SHA384_DIGEST_LENGTH);
        return 0;
    }
    return 1;
}

} // namespace

extern "C" {

void iceland_ufs_io_lock(void)
{
    if (g_ufs_rwlock) {
        IORWLockWrite(g_ufs_rwlock);
    }
}

void iceland_ufs_io_unlock(void)
{
    if (g_ufs_rwlock) {
        IORWLockUnlock(g_ufs_rwlock);
    }
}

int iceland_ufs_mq_acquire(uint8_t **out_slot_va, uint32_t *out_max_secs)
{
    if (!g_mq_active || !g_slot_lock || !g_mq_active_slots) {
        return -1;
    }
    IOLockLock(g_slot_lock);
    while (!g_slot_free) {
        IOLockSleep(g_slot_lock, &g_slot_free, THREAD_UNINT);
    }
    const int s = __builtin_ctz(g_slot_free);
    g_slot_free &= ~(1u << s);
    IOLockUnlock(g_slot_lock);
    const uint32_t cur = __atomic_add_fetch(&g_mq_cur_qd, 1u, __ATOMIC_RELAXED);
    uint32_t pk = __atomic_load_n(&g_mq_peak_qd, __ATOMIC_RELAXED);
    while (cur > pk && !__atomic_compare_exchange_n(&g_mq_peak_qd, &pk, cur, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    if (out_slot_va) *out_slot_va = g_mq_slot_va[s];
    if (out_max_secs) *out_max_secs = g_mq_slot_secs;
    return s;
}

void iceland_ufs_mq_release(int slot)
{
    if (slot < 0 || static_cast<uint32_t>(slot) >= g_mq_active_slots || !g_slot_lock) {
        return;
    }
    __atomic_sub_fetch(&g_mq_cur_qd, 1u, __ATOMIC_RELAXED);
    IOLockLock(g_slot_lock);
    g_slot_free |= (1u << slot);
    IOLockWakeup(g_slot_lock, &g_slot_free, true);
    IOLockUnlock(g_slot_lock);
}

int iceland_ufs_mq_read_unixnu(int slot, uint64_t rel_lba, uint32_t sectors, void *dst)
{
    if (slot < 0 || !g_mq_active) {
        iceland_ufs_io_lock();
        int r = opd_ufs_unixnu_read(rel_lba, sectors, dst);
        iceland_ufs_io_unlock();
        return r;
    }
    IORWLockRead(g_ufs_rwlock);
    int r = opd_ufs_mq_read(static_cast<uint32_t>(slot), rel_lba, sectors, dst);
    IORWLockUnlock(g_ufs_rwlock);
    if (r != 0) {
        IORWLockWrite(g_ufs_rwlock);
        int rec = opd_ufs_recover();
        IORWLockUnlock(g_ufs_rwlock);
        if (rec == 0) {
            IORWLockRead(g_ufs_rwlock);
            r = opd_ufs_mq_read(static_cast<uint32_t>(slot), rel_lba, sectors, dst);
            IORWLockUnlock(g_ufs_rwlock);
        }
    }
    return r;
}

int iceland_ufs_mq_write_unixnu(int slot, uint64_t rel_lba, uint32_t sectors, const void *src, int fua)
{
    if (slot < 0 || !g_mq_active) {
        iceland_ufs_io_lock();
        int r = opd_ufs_unixnu_write(rel_lba, sectors, src, fua);
        iceland_ufs_io_unlock();
        return r;
    }
    IORWLockRead(g_ufs_rwlock);
    int r = opd_ufs_mq_write(static_cast<uint32_t>(slot), rel_lba, sectors, src, fua);
    IORWLockUnlock(g_ufs_rwlock);
    if (r != 0) {
        IORWLockWrite(g_ufs_rwlock);
        int rec = opd_ufs_recover();
        IORWLockUnlock(g_ufs_rwlock);
        if (rec == 0) {
            IORWLockRead(g_ufs_rwlock);
            r = opd_ufs_mq_write(static_cast<uint32_t>(slot), rel_lba, sectors, src, fua);
            IORWLockUnlock(g_ufs_rwlock);
        }
    }
    return r;
}

const OSMetaClass *native_source_storage_parent(void)
{
    return g_storage_parent;
}

/* --- Verified Root / SystemOS / App authorization hooks expected by XNU patches --- */
int native_verified_block_root_authorized(dev_t device)
{
    return verified_volume_query(device, nullptr, nullptr);
}

int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48])
{
    if (!digest) return 0;
    bzero(digest, SHA384_DIGEST_LENGTH);
    if (!uuid || strlen(uuid) != 36) return 0;
    return verified_volume_query(device, uuid, digest);
}

int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size)
{
    if (!uuid || !device || !path || size < 6 || strlen(uuid) != 36) return 0;
    *device = NODEV;
    path[0] = 0;

    /* Wait up to 15s for asynchronous AppleAPFSContainerScheme matching to publish IOMedia + BSD name */
    for (unsigned attempt = 0; attempt < 150; ++attempt) {
        OSDictionary *matching = IOService::serviceMatching("IOMedia");
        OSDictionary *properties = OSDictionary::withCapacity(1);
        OSString *wanted = OSString::withCString(uuid);
        if (!matching || !properties || !wanted) {
            OSSafeReleaseNULL(wanted);
            OSSafeReleaseNULL(properties);
            OSSafeReleaseNULL(matching);
            return 0;
        }
        bool ready = properties->setObject("UUID", wanted) && matching->setObject("IOPropertyMatch", properties);
        wanted->release();
        properties->release();
        OSIterator *iterator = ready ? IOService::getMatchingServices(matching) : nullptr;
        matching->release();
        if (!iterator) {
            IOSleep(100);
            continue;
        }
        unsigned matches = 0;
        bool authenticated = false;
        dev_t candidate = NODEV;
        char candidatePath[64] = {};
        while (OSObject *object = iterator->getNextObject()) {
            IOService *media = OSDynamicCast(IOService, object);
            if (!media) continue;
            if (++matches != 1) {
                authenticated = false;
                break;
            }
            OSString *identity = OSDynamicCast(OSString, media->getProperty("UUID"));
            OSString *name = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
            OSNumber *mjr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
            OSNumber *mnr = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
            if (!identity || strcmp(identity->getCStringNoCopy(), uuid) != 0 || !name || !mjr || !mnr ||
                !name->getLength() || name->getLength() >= sizeof(candidatePath) - 6 || name->getLength() >= size - 6 ||
                mjr->unsigned64BitValue() > 255 || mnr->unsigned64BitValue() > 0xffffff) {
                continue;
            }
            candidate = static_cast<dev_t>(makedev(mjr->unsigned32BitValue(), mnr->unsigned32BitValue()));
            if (!native_verified_block_root_authorized(candidate)) continue;
            snprintf(candidatePath, sizeof(candidatePath), "/dev/%s", name->getCStringNoCopy());
            authenticated = true;
        }
        iterator->release();
        if (authenticated && matches == 1) {
            *device = candidate;
            strlcpy(path, candidatePath, size);
            IOLog("IcelandUfs: volume_device(%s) -> %s (dev=0x%x) after %u ms\n",
                  uuid, candidatePath, static_cast<unsigned>(candidate), attempt * 100U);
            return 1;
        }
        IOSleep(100);
    }
    IOLog("IcelandUfs: volume_device(%s) TIMED OUT after 15000 ms\n", uuid);
    return 0;
}

/* --- Persistent Data overlay hooks consumed by NativeRamBlock.cpp (PersistOverlay) --- */
unsigned native_ufs_store_mode(void)
{
    uint32_t persist_arg = 2;
    (void)PE_parse_boot_argn("data-persist", &persist_arg, sizeof(persist_arg));
    if (persist_arg == 0 || g_data_store_rel_lba == 0 || g_data_store_sectors == 0) {
        return 0;
    }
    return persist_arg == 1 ? 1U : 2U;
}

int native_ufs_store_open(uint64_t blocks, uint64_t *first_lba, const char **why)
{
    if (!g_data_store_rel_lba || !g_data_store_sectors) {
        if (why) *why = "unixnu data window unavailable";
        return 0;
    }
    if (blocks == 0 || blocks > g_data_store_sectors) {
        if (why) *why = "requested Data overlay exceeds unixnu free space";
        return 0;
    }
    g_data_store_open = true;
    if (first_lba) *first_lba = g_unixnu_first_lba + g_data_store_rel_lba;
    if (why) *why = "ok";
    IOLog("IcelandUfs: opened persistent Data store at unixnu rel_lba=%llu (%llu blocks = %llu MiB)\n",
          g_data_store_rel_lba, blocks, (blocks * 4096ULL) >> 20);
    return 1;
}

int native_ufs_store_read(uint64_t block, uint32_t count, void *dst)
{
    if (!g_data_store_open || !dst || count == 0 || block >= g_data_store_sectors || count > g_data_store_sectors - block) {
        return 0;
    }
    int slot = iceland_ufs_mq_acquire(nullptr, nullptr);
    int r = iceland_ufs_mq_read_unixnu(slot, g_data_store_rel_lba + block, count, dst);
    if (slot >= 0) iceland_ufs_mq_release(slot);
    return r == 0 ? 1 : 0;
}

struct NativeUfsStoreRun {
    uint64_t rel;
    uint32_t blocks;
    void *dst;
};

int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count)
{
    if (!runs || count == 0) {
        return 0;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (!native_ufs_store_read(runs[i].rel, runs[i].blocks, runs[i].dst)) {
            return 0;
        }
    }
    return 1;
}

int native_ufs_store_write(uint64_t block, uint32_t count, const void *src)
{
    if (!g_data_store_open || !src || count == 0 || block >= g_data_store_sectors || count > g_data_store_sectors - block) {
        return 0;
    }
    int slot = iceland_ufs_mq_acquire(nullptr, nullptr);
    int r = iceland_ufs_mq_write_unixnu(slot, g_data_store_rel_lba + block, count, src, 1);
    if (slot >= 0) iceland_ufs_mq_release(slot);
    return r == 0 ? 1 : 0;
}

int native_ufs_store_write_cached(uint64_t block, uint32_t count, const void *src)
{
    if (!g_data_store_open || !src || count == 0 || block >= g_data_store_sectors || count > g_data_store_sectors - block) {
        return 0;
    }
    int slot = iceland_ufs_mq_acquire(nullptr, nullptr);
    int r = iceland_ufs_mq_write_unixnu(slot, g_data_store_rel_lba + block, count, src, 0);
    if (slot >= 0) iceland_ufs_mq_release(slot);
    return r == 0 ? 1 : 0;
}

int native_ufs_store_sync(void)
{
    if (!g_data_store_open) return 0;
    iceland_ufs_io_lock();
    int r = opd_ufs_unixnu_sync();
    iceland_ufs_io_unlock();
    return r == 0 ? 1 : 0;
}

unsigned native_ufs_store_gpt_check(void)
{
    iceland_ufs_io_lock();
    int ok = opd_ufs_unixnu_gpt_check();
    iceland_ufs_io_unlock();
    return ok ? 1U : 0U;
}

} // extern "C"

class NativeUfs : public IOService {
    OSDeclareDefaultStructors(NativeUfs)
public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
};

OSDefineMetaClassAndStructors(NativeUfs, IOService)

IOService *NativeUfs::probe(IOService *provider, SInt32 *score)
{
    if (!OSDynamicCast(IOPlatformExpertDevice, provider)) {
        return nullptr;
    }
    if (g_storage_started) {
        return nullptr;
    }
    return IOService::probe(provider, score);
}

bool NativeUfs::start(IOService *provider)
{
    if (!IOService::start(provider)) {
        return false;
    }
    if (g_storage_started) {
        return false;
    }
    g_storage_started = true;

    g_ufs_rwlock = IORWLockAlloc();
    g_slot_lock = IOLockAlloc();
    if (!g_ufs_rwlock || !g_slot_lock) {
        IOLog("IcelandUfs: lock alloc failed\n");
        return false;
    }
    g_native_ufs_svc = this;

    /* Start periodic Core-5 Guardian heartbeat & UFS log flush right away! */
    (void)PE_parse_boot_argn("opd2513-auto-reboot", &g_auto_reboot_secs, sizeof(g_auto_reboot_secs));
    g_hb_call = thread_call_allocate(heartbeat_tick, nullptr);
    if (g_hb_call) {
        uint64_t deadline = 0;
        clock_interval_to_deadline(3, kSecondScale, &deadline);
        thread_call_enter_delayed(g_hb_call, deadline);
    }

    IOLog("IcelandUfs: starting SM8850P UFS 4.1 SourceStorage on OPD2513 (auto_reboot=%us)\n", g_auto_reboot_secs);

    iceland_ufs_io_lock();
    int ufs_rc = opd_ufs_unixnu_init(&g_unixnu_first_lba, &g_unixnu_last_lba);
    if (ufs_rc != 0 || g_unixnu_last_lba <= g_unixnu_first_lba) {
        iceland_ufs_io_unlock();
        IOLog("IcelandUfs: opd_ufs_unixnu_init failed rc=%d\n", ufs_rc);
        return false;
    }
    g_unixnu_total_sectors = g_unixnu_last_lba - g_unixnu_first_lba + 1ULL;
    IOLog("IcelandUfs: verified GPT unixnu LBA %llu..%llu (%llu sectors = %llu MiB)\n",
          g_unixnu_first_lba, g_unixnu_last_lba, g_unixnu_total_sectors, (g_unixnu_total_sectors * 4096ULL) >> 20);

    uint8_t *hdr = static_cast<uint8_t *>(IOMalloc(4096));
    if (!hdr) {
        iceland_ufs_io_unlock();
        return false;
    }
    int rd_rc = opd_ufs_unixnu_read(0, 1, hdr);
    iceland_ufs_io_unlock();

    if (rd_rc != 0) {
        IOFree(hdr, 4096);
        IOLog("IcelandUfs: failed to read SHNGROOT sector 0 rc=%d\n", rd_rc);
        return false;
    }

    if (memcmp(hdr, "SHNGROOT", 8) != 0) {
        IOFree(hdr, 4096);
        IOLog("IcelandUfs: SHNGROOT magic missing at unixnu LBA 0\n");
        return false;
    }

    uint8_t computed[32];
    SHA256_CTX sha;
    SHA256_Init(&sha);
    SHA256_Update(&sha, hdr, 4064);
    SHA256_Final(computed, &sha);
    if (memcmp(computed, hdr + 4064, 32) != 0) {
        IOFree(hdr, 4096);
        IOLog("IcelandUfs: SHNGROOT header SHA-256 mismatch!\n");
        return false;
    }

    /* Step 1+2: Read-only UniPro Gear probe + 16-slot Normal-WB Multi-Queue in dedicated
     * Low_Kernel_RAM DMA arena (0x82A00000..0x83B00000, strictly excluded from arm_vm_init.c extra_runs!)
     * + SPI 0x109 IRQ completion + strict 16-slot read-only self-test against verified hdr[4096]. */
    {
        char linkInfo[160] = {};
        iceland_ufs_io_lock();
        (void)opd_ufs_probe_gear(linkInfo, sizeof(linkInfo));
        iceland_ufs_io_unlock();
        IOLog("IcelandUfs: UniPro link: %s\n", linkInfo);
        setProperty("IcelandUfsLink", linkInfo);

        char fastStat[160] = "fallback-map";
        IODeviceMemory *ucdMem = IODeviceMemory::withRange(kMqUcdPa, kMqSlots * 4096u);
        IODeviceMemory *dataMem = IODeviceMemory::withRange(kMqDataPa, kMqSlots * kMqSlotBytes);
        IOMemoryMap *ucdMap = ucdMem ? ucdMem->map(kIOMapAnywhere | kIOMapCopybackCache) : nullptr;
        IOMemoryMap *dataMap = dataMem ? dataMem->map(kIOMapAnywhere | kIOMapCopybackCache) : nullptr;
        if (ucdMem) ucdMem->release();
        if (dataMem) dataMem->release();

        if (ucdMap && dataMap) {
            uint8_t *ucdVa = reinterpret_cast<uint8_t *>(ucdMap->getVirtualAddress());
            uint8_t *dataVa = reinterpret_cast<uint8_t *>(dataMap->getVirtualAddress());
            void *slotVas[kMqSlots] = {};
            uint64_t slotPas[kMqSlots] = {};
            bool testOk = false;
            if (ucdVa && dataVa && (((uintptr_t)ucdVa) & 4095UL) == 0 && (((uintptr_t)dataVa) & 4095UL) == 0) {
                for (uint32_t s = 0; s < kMqSlots; ++s) {
                    slotVas[s] = dataVa + static_cast<size_t>(s) * kMqSlotBytes;
                    slotPas[s] = kMqDataPa + static_cast<uint64_t>(s) * kMqSlotBytes;
                }
                iceland_ufs_io_lock();
                int cfgRc = opd_ufs_mq_configure(ucdVa, kMqUcdPa, slotVas, slotPas,
                                                 kMqSlots, kMqSlotBytes, ufsSlotWait);
                if (cfgRc == 0) {
                    (void)tryAttachUfsIrq();
                    g_mq_coherent = opd_ufs_mq_probe_coherent(hdr);
                    int useCoh = (g_mq_coherent == 1) ? 1 : 0;
                    unsigned failSlot = 99u;
                    for (int pass = 0; pass < 2; ++pass) {
                        opd_ufs_mq_set_coherent(useCoh);
                        testOk = true;
                        failSlot = 99u;
                        for (uint32_t s = 0; s < kMqSlots; ++s) {
                            uint8_t *sva = static_cast<uint8_t *>(slotVas[s]);
                            memset(sva, static_cast<int>(0xA5u ^ s), 4096);
                            int r = opd_ufs_mq_read(s, 0, 1, sva);
                            if (r != 0 || memcmp(sva, hdr, 4096) != 0) {
                                testOk = false;
                                failSlot = s;
                                break;
                            }
                        }
                        if (testOk) {
                            uint8_t *tmp320k = static_cast<uint8_t *>(IOMalloc(80u * 4096u));
                            if (tmp320k) {
                                memset(tmp320k, 0x5A, 4096);
                                int r2 = opd_ufs_mq_read(kMqSlots - 1u, 0, 80u, tmp320k);
                                if (r2 != 0 || memcmp(tmp320k, hdr, 4096) != 0) {
                                    testOk = false;
                                    failSlot = 100u;
                                }
                                IOFree(tmp320k, 80u * 4096u);
                            } else {
                                testOk = false;
                                failSlot = 101u;
                            }
                        }
                        if (testOk || !useCoh) break;
                        useCoh = 0;
                        g_mq_coherent = 0;
                    }
                    if (!testOk) {
                        opd_ufs_mq_set_coherent(0);
                        opd_ufs_irq_set_enabled(0);
                        opd_ufs_mq_configure(nullptr, 0, nullptr, nullptr, 0, 0, nullptr);
                        snprintf(fastStat, sizeof(fastStat), "fallback-mq-selftest-fail slot=%u coh=%d",
                                 failSlot, g_mq_coherent);
                    }
                } else {
                    snprintf(fastStat, sizeof(fastStat), "fallback-mq-cfg rc=%d", cfgRc);
                }
                iceland_ufs_io_unlock();
            }
            if (testOk) {
                g_mq_ucd_map = ucdMap;
                g_mq_data_map = dataMap;
                for (uint32_t s = 0; s < kMqSlots; ++s) {
                    g_mq_slot_va[s] = static_cast<uint8_t *>(slotVas[s]);
                    g_mq_slot_pa[s] = slotPas[s];
                }
                g_mq_active_slots = kMqSlots;
                g_mq_slot_secs = kMqSlotBytes / 4096u;
                g_slot_free = (1u << kMqSlots) - 1u;
                g_mq_active = true;
                snprintf(g_mq_stat_prefix, sizeof(g_mq_stat_prefix),
                         "mq=%u ucd=0x%llx data=0x%llx kib=%u selftest=PASS",
                         kMqSlots, static_cast<unsigned long long>(kMqUcdPa),
                         static_cast<unsigned long long>(kMqDataPa), kMqSlotBytes >> 10);
                updateFastDmaStatProp(g_mq_stat_prefix);
            } else {
                ucdMap->release();
                dataMap->release();
                setProperty("IcelandFastDma", fastStat);
            }
        } else {
            if (ucdMap) ucdMap->release();
            if (dataMap) dataMap->release();
            setProperty("IcelandFastDma", fastStat);
        }
        IOLog("IcelandUfs: MQ status active=%u slots=%u kib=%u irq=%u(n=%llu) coh=%d\n",
              g_mq_active ? 1u : 0u, g_mq_active_slots, g_mq_slot_secs * 4u,
              __atomic_load_n(&g_ufs_irq_attached, __ATOMIC_ACQUIRE),
              static_cast<unsigned long long>(__atomic_load_n(&g_ufs_irq_count, __ATOMIC_RELAXED)),
              g_mq_coherent);
    }

    uint32_t version = rd_le32(hdr + 8);
    uint32_t count = rd_le32(hdr + 12);
    uint64_t image_bytes = rd_le64(hdr + 16);
    IOLog("IcelandUfs: SHNGROOT v%u count=%u image_bytes=%llu (%llu MiB) SHA-256 OK\n",
          version, count, image_bytes, image_bytes >> 20);

    if ((version != 1 && version != 2) || count == 0 || count > 8 ||
        image_bytes < 0x100000ULL || image_bytes > g_unixnu_total_sectors * 4096ULL) {
        IOFree(hdr, 4096);
        IOLog("IcelandUfs: invalid SHNGROOT geometry\n");
        return false;
    }

    /* Set hardware write protection floor strictly ABOVE SHNGROOT image (1 MiB aligned) */
    uint64_t data_start_bytes = (image_bytes + 0xFFFFFULL) & ~0xFFFFFULL;
    g_data_store_rel_lba = data_start_bytes / 4096ULL;
    g_data_store_sectors = (g_unixnu_total_sectors > g_data_store_rel_lba)
                               ? (g_unixnu_total_sectors - g_data_store_rel_lba)
                               : 0;
    iceland_ufs_io_lock();
    opd_ufs_unixnu_set_data_min_rel_lba(g_data_store_rel_lba);
    iceland_ufs_io_unlock();
    IOLog("IcelandUfs: Data store floor rel_lba=%llu, free=%llu MiB\n",
          g_data_store_rel_lba, (g_data_store_sectors * 4096ULL) >> 20);

    /* Parse windows and match compile-time macOS 27.3 profile pins */
    struct Pin {
        const char *name;
        const char *uuid;
        const char *sha256_hex;
    };
    static const Pin kPins[] = {
        { "OS",       ICELAND_OS_VOLUME_UUID,       ICELAND_OS_IMAGE_SHA256 },
        { "SystemOS", ICELAND_SYSTEMOS_VOLUME_UUID, ICELAND_SYSTEMOS_IMAGE_SHA256 },
        { "App",      ICELAND_APP_VOLUME_UUID,      ICELAND_APP_IMAGE_SHA256 },
    };

    IcelandWindowSpec specs[4];
    unsigned num_windows = 0;
    for (uint32_t i = 0; i < count && num_windows < 4; ++i) {
        const uint8_t *ent = hdr + 24 + i * 128;
        char wname[33];
        memcpy(wname, ent, 32);
        wname[32] = '\0';
        uint64_t woff = rd_le64(ent + 32);
        uint64_t wsize = rd_le64(ent + 40);
        uint32_t wblk = rd_le32(ent + 48);
        uint32_t wflags = rd_le32(ent + 52);
        const uint8_t *wsha = ent + 56;
        if (wflags != 1 || wblk != 512) {
            continue; /* Skip data objects (flags == 3) */
        }
        if (woff + wsize > image_bytes || (woff & 4095) || (wsize & 511)) {
            IOLog("IcelandUfs: skipping malformed window %s\n", wname);
            continue;
        }
        IcelandWindowSpec &sp = specs[num_windows];
        bzero(&sp, sizeof(sp));
        strlcpy(sp.name, wname, sizeof(sp.name));
        sp.offset_bytes = woff;
        sp.size_bytes = wsize;
        memcpy(sp.image_sha256, wsha, 32);

        for (unsigned p = 0; p < sizeof(kPins) / sizeof(kPins[0]); ++p) {
            if (strcmp(wname, kPins[p].name) == 0) {
                uint8_t pinned[32];
                if (parse_hex32(kPins[p].sha256_hex, pinned) && memcmp(pinned, wsha, 32) == 0) {
                    strlcpy(sp.volume_uuid, kPins[p].uuid, sizeof(sp.volume_uuid));
                    IOLog("IcelandUfs: window %s offset=0x%llx size=%llu MiB PIN MATCH uuid=%s\n",
                          sp.name, sp.offset_bytes, sp.size_bytes >> 20, sp.volume_uuid);
                } else {
                    IOLog("IcelandUfs: WARNING window %s SHA-256 did not match compile pin!\n", sp.name);
                }
                break;
            }
        }
        num_windows++;
    }
    IOFree(hdr, 4096);

    if (num_windows == 0) {
        IOLog("IcelandUfs: no valid block windows found in SHNGROOT\n");
        return false;
    }

    /* Load Apple's prelinked IOStorageFamily before late-registering subclasses!
     * (APFS is loaded by IOKit personality / offline-apfs-load=1 after vfsinit() in bsd_init.) */
    OSReturn kr = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    IOLog("IcelandUfs: load IOStorageFamily -> 0x%x\n", kr);

    const OSSymbol *sym = OSSymbol::withCStringNoCopy("IOBlockStorageDevice");
    const OSMetaClass *parent = sym ? OSMetaClass::getMetaClassWithName(sym) : nullptr;
    if (sym) sym->release();
    if (!parent) {
        IOLog("IcelandUfs: FATAL IOBlockStorageDevice MetaClass not found!\n");
        return false;
    }
    IOLog("IcelandUfs: IOBlockStorageDevice MetaClass=%p classSize=%u (expected=%u)\n",
          parent, parent->getClassSize(), iceland_expected_ioblockstoragedevice_size);
    if (parent->getClassSize() != iceland_expected_ioblockstoragedevice_size) {
        IOLog("IcelandUfs: FATAL IOBlockStorageDevice size mismatch (%u != %u)!\n",
              parent->getClassSize(), iceland_expected_ioblockstoragedevice_size);
        return false;
    }

    g_storage_parent = parent;
    void *tok = OSMetaClass::preModLoad("com.apple.iokit.IOStorageFamily");
    if (!tok) {
        IOLog("IcelandUfs: FATAL OSMetaClass::preModLoad failed!\n");
        return false;
    }
    __GLOBAL__sub_I_IOBlockStorageDevice_cpp();
    __GLOBAL__sub_I_IcelandUfs_cpp();
    __GLOBAL__sub_I_NativeRamBlock_cpp();
    OSReturn post_kr = OSMetaClass::postModLoad(tok);
    IOLog("IcelandUfs: late-registered storage classes postModLoad=0x%x\n", post_kr);
    if (post_kr != kOSReturnSuccess) {
        return false;
    }

    /* Publish OS, SystemOS, App read-only block devices */
    for (unsigned i = 0; i < num_windows; ++i) {
        IOService *win = iceland_create_ufs_window(&specs[i], this);
        IOLog("IcelandUfs: published window %s -> %p\n", specs[i].name, win);
    }

    /* Publish NativeRamBlock (macOS Data seed + persistent UFS overlay) */
    IOService *ram = iceland_create_ram_block(this);
    IOLog("IcelandUfs: published NativeRamBlock -> %p\n", ram);

    /* Plan A: Expose remaining unused unixnu tail (> 128 GiB PersistOverlay + 64 MiB guard) as a
     * native 4K read-write persistent UFS disk ("Extra", ~155.6 GiB) without touching existing Data. */
    constexpr uint64_t kDataOverlayReserve = 33555457ULL + 16384ULL; // 128 GiB PersistOverlay + 64 MiB guard
    const uint64_t extra_rel_lba = (g_data_store_rel_lba + kDataOverlayReserve + 255ULL) & ~255ULL;
    if (g_unixnu_total_sectors > extra_rel_lba + 262144ULL) {
        const uint64_t extra_sectors = (g_unixnu_total_sectors - extra_rel_lba) & ~255ULL;
        IcelandWindowSpec extra = {};
        strlcpy(extra.name, "Extra", sizeof(extra.name));
        extra.offset_bytes = extra_rel_lba * 4096ULL;
        extra.size_bytes = extra_sectors * 4096ULL;
        extra.writable = 1u;
        extra.block_size = 4096u;
        IOService *extraWin = iceland_create_ufs_window(&extra, this);
        IOLog("IcelandUfs: published persistent RW Extra disk rel_lba=%llu (%llu MiB) -> %p\n",
              extra_rel_lba, extra.size_bytes >> 20, extraWin);
    }

    iceland_ufs_io_lock();
    opd2513_ufs_heartbeat_flush("xnu-storage-ready");
    iceland_ufs_io_unlock();

    registerService();
    return true;
}
