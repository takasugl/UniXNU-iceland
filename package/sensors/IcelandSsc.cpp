// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8850P ADSP sensor PD. No Android filesystem access or application launches.
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <mach/mach_time.h>
#include <pexpert/pexpert.h>
#include "ShengAdsp.h"
#include "IcelandLight.h"
#include "IcelandRegistry.h"
#include "IcelandRpc.h"
#include "IcelandSscSleep.h"

extern "C" void iceland_power_log(const char *, ...) __attribute__((format(printf, 1, 2)));

namespace {
uint64_t nowMs() {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}
IcelandLight light{};
ShengAdspChannel *ipc, *rpc;
uint32_t generation, pending;
IcelandSscSleep sleepGate;
bool active;
IcelandRpc session{};
ShengSensorsVfs files{};
IOMemoryMap *dmaMap;
uint8_t *dma;
uint64_t waiting, received;
int32_t result;
uint32_t hits, misses;

// The GLINK thread is the sole owner of the router. FastRPC file service
// callbacks execute separately so allocations never block audio delivery.
int send(void *, const uint8_t *p, uint32_t n) { return sheng_adsp_send(ipc, p, n); }
void ipcState(void *, int up) {
    light.reset(send, nullptr, up != 0);
    iceland_power_log("[als] QRTR up=%d\n", up);
}
void ipcRx(void *, const uint8_t *p, uint32_t n) {
    if (n < 32 || (qsh_rd32(p + 4) == QCOM_QRTR_DATA && qsh_rd32(p + 24) != 1)) return;
    qcom_qrtr_receive(&light.router, p, n);
}
void signal() {
    __atomic_store_n(&pending, 1u, __ATOMIC_RELEASE);
    thread_wakeup(event_t(&pending));
}
void waitMs(uint32_t ms) {
    if (__atomic_exchange_n(&pending, 0u, __ATOMIC_ACQ_REL)) return;
    assert_wait_timeout(event_t(&pending), THREAD_UNINT, ms, NSEC_PER_MSEC);
    if (__atomic_exchange_n(&pending, 0u, __ATOMIC_ACQ_REL)) clear_wait(current_thread(), THREAD_AWAKENED);
    thread_block(THREAD_CONTINUE_NULL);
}
void rpcState(void *, int up) {
    uint32_t g = __atomic_load_n(&generation, __ATOMIC_RELAXED);
    if (bool(g & 1u) != bool(up)) {
        __atomic_add_fetch(&generation, 1u, __ATOMIC_RELEASE);
        signal();
    }
}
void rpcRx(void *, const uint8_t *p, uint32_t n) {
    uint64_t ctx = 0;
    int32_t rv = -1;
    if (qcom_fastrpc_parse_rsp(p, n, &ctx, &rv) || !ctx) return;
    if (!__atomic_compare_exchange_n(&waiting, &ctx, 0ULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&result, rv, __ATOMIC_RELAXED);
    __atomic_store_n(&received, ctx, __ATOMIC_RELEASE);
    signal();
}
void *alloc(void *, size_t n) {
    if (!n || n > ICELAND_SNS_READ_CAP) return nullptr;
    auto *p = static_cast<size_t *>(IOMallocData(n + sizeof(size_t)));
    if (!p) return nullptr;
    *p = n;
    return p + 1;
}
void reclaim(void *, void *p) {
    if (!p) return;
    auto *h = static_cast<size_t *>(p) - 1;
    IOFreeData(h, *h + sizeof(size_t));
}
int load(void *, const char *path, uint8_t **buf, uint32_t *n) {
    int rc = sheng_sns_vfs_read(&files, path, buf, n);
    if (rc) ++misses; else ++hits;
    return rc;
}
int save(void *, const char *path, uint32_t off, const uint8_t *buf, uint32_t len) {
    return sheng_sns_vfs_write_at(&files, path, off, buf, len);
}
int statFile(void *, const char *path, int *dir, uint64_t *n) {
    return sheng_sns_vfs_stat(&files, path, dir, n);
}
int listDir(void *, const char *path, uint8_t **out, uint32_t *n) {
    return sheng_sns_vfs_list_dir(&files, path, out, n);
}
IOMemoryMap *map(uint64_t pa, uint32_t bytes, IOOptionBits cache) {
    IODeviceMemory *mem = IODeviceMemory::withRange(pa, bytes);
    if (!mem) return nullptr;
    auto *m = mem->map(kIOMapAnywhere | cache);
    mem->release();
    if (m && !m->getVirtualAddress()) { m->release(); return nullptr; }
    return m;
}
uint32_t rd(void *ctx, unsigned off) {
    uint32_t word = static_cast<volatile uint32_t *>(ctx)[off >> 2];
    __asm__ volatile("dsb ld" ::: "memory");
    return word;
}
void wr(void *ctx, unsigned off, uint32_t v) {
    __asm__ volatile("dsb st" ::: "memory");
    static_cast<volatile uint32_t *>(ctx)[off >> 2] = v;
    __asm__ volatile("dsb sy" ::: "memory");
}
bool prepare(uint32_t epoch) {
    using namespace IcelandSensorDma;
    if (!session.shadow) session.shadow = static_cast<uint8_t *>(IOMallocData(size));
    if (!session.shadow) return false;
    if (!dmaMap) dmaMap = map(base, size, kIOMapWriteCombineCache);
    if (!dmaMap) return false;
    // The OPD2513 apps SMMU from the board DT. Wait for the existing
    // playback and microphone stream mappings, without changing their bank.
    auto *smmu = map(0x15000000ull, 0x100000u, kIOMapInhibitCache);
    if (!smmu) return false;
    smmu_io io{reinterpret_cast<void *>(smmu->getVirtualAddress()), rd, wr};
    bool ok = false;
    for (unsigned i = 0; i < 50 && epoch == __atomic_load_n(&generation, __ATOMIC_ACQUIRE); ++i) {
        if (route(io)) { ok = true; break; }
        IOSleep(100);
    }
    smmu->release();
    if (!ok) return false;
    dma = reinterpret_cast<uint8_t *>(dmaMap->getVirtualAddress());
    iceland_sensor_dma_zero(dma, size);
    memset(session.shadow, 0, size);
    return true;
}
void run(uint32_t epoch) {
    uint32_t retries = 0;
    if (!prepare(epoch)) { iceland_power_log("[als] sensor DMA unavailable\n"); return; }
    sheng_sns_vfs_init(&files, kShengSensorRegFiles, kShengSensorRegFileCount, alloc, reclaim, nullptr);
    qcom_flis_init(&session.listener, load, [](void *c, uint8_t *p) { reclaim(c,p); },
                   statFile, listDir, nullptr, nullptr);
    qcom_flis_set_write_cb(&session.listener, save);
    bool more = session.build(IcelandRpc::Attach);
    while (more && epoch == __atomic_load_n(&generation, __ATOMIC_ACQUIRE)) {
        const bool listen = session.stage == IcelandRpc::Next;
        const uint32_t off = session.stage == IcelandRpc::Release ? IcelandRpc::releaseOff : 0u;
        IcelandSensorDma::iceland_sensor_dma_copy(
            dma + off, session.shadow + off, QCOM_FASTRPC_PAGE_SIZE);
        if (session.payload)
            IcelandSensorDma::iceland_sensor_dma_copy(
                dma + FLIS_PREV_OFF, session.shadow + FLIS_PREV_OFF,
                session.payload);
        __asm__ volatile("dsb sy" ::: "memory");
        const uint64_t id = session.msg.ctx;
        __atomic_store_n(&received, 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&waiting, id, __ATOMIC_RELEASE);
        const uint64_t end = nowMs() + 3000;
        bool sent = false;
        while (epoch == __atomic_load_n(&generation, __ATOMIC_ACQUIRE)) {
            if (!sent) sent = !sheng_adsp_send(rpc, &session.msg, sizeof(session.msg));
            if (__atomic_load_n(&received, __ATOMIC_ACQUIRE) == id) break;
            if ((!sent || !listen) && nowMs() >= end) break;
            waitMs(!sent ? 10u : listen ? 30000u : 100u);
        }
        if (epoch != __atomic_load_n(&generation, __ATOMIC_ACQUIRE)) break;
        if (__atomic_load_n(&received, __ATOMIC_ACQUIRE) != id) {
            iceland_power_log("[als] RPC timeout step=%u\n", unsigned(session.stage));
            more = session.stage != IcelandRpc::Release && (sent || session.stage != IcelandRpc::Attach)
                    && session.build(IcelandRpc::Release);
            continue;
        }
        __asm__ volatile("dsb sy" ::: "memory");
        const auto rv = __atomic_load_n(&result, __ATOMIC_RELAXED);
        if (!listen || rv || session.listener.calls == 0 || session.listener.calls == 128)
            iceland_power_log("[als] RPC step=%u status=%d calls=%u hit=%u miss=%u\n",
                unsigned(session.stage), rv, session.listener.calls, hits, misses);
        if (session.stage == IcelandRpc::Attach && rv && ++retries <= 3u) {
            IOSleep(2000);
            more = session.build(IcelandRpc::Attach);
        } else more = session.reply(rv, dma);
    }
    __atomic_store_n(&waiting, 0ULL, __ATOMIC_RELEASE);
    qcom_flis_shutdown(&session.listener);
    sheng_sns_vfs_shutdown(&files);
}
void worker(void *, wait_result_t) {
    uint32_t prior = 0;
    for (;;) {
        const auto epoch = __atomic_load_n(&generation, __ATOMIC_ACQUIRE);
        if ((epoch & 1u) && epoch != prior) {
            prior = epoch;
            run(epoch);
        } else waitMs(30000u);
    }
}
} // namespace

extern "C" void iceland_ssc_start(void) {
    unsigned enabled = 1;
    PE_parse_boot_argn("iceland-als", &enabled, sizeof enabled);
    if (enabled != 1 || active) return;
    const ShengAdspClient q{ipcState, ipcRx}, f{rpcState, rpcRx};
    ipc = sheng_adsp_channel("IPCRTR", 1200, 16, 0, &q, nullptr);
    if (!ipc) return;
    rpc = sheng_adsp_channel("fastrpcglink-apps-dsp", 256, 4, 0, &f, nullptr);
    if (!rpc) return;
    thread_t th = nullptr;
    if (kernel_thread_start(worker, nullptr, &th) != KERN_SUCCESS) return;
    thread_deallocate(th);
    iceland_als_hid_init();
    active = true;
}
extern "C" void iceland_ssc_sleep(bool asleep) {
    sleepGate.set(asleep);
}
extern "C" void iceland_ssc_tick(void) {
    if (!active) return;
    bool asleep = false;
    if (sleepGate.transition(asleep)) {
        // A sleep and wake can both complete in the power thread between GLINK
        // ticks. Force the invalidating transition even when the final state is
        // awake so an old wake-enabled subscription can never survive sleep.
        if (!asleep) light.setAsleep(true);
        light.setAsleep(asleep);
    }
    light.tick(nowMs());
    static bool reported;
    if (light.samples && !reported) {
        reported = true;
        iceland_power_log("[als] received validated light reading\n");
    }
}
