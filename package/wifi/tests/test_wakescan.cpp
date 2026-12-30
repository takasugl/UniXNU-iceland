// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only synthetic station. test_wakescan.py supplies the actual callbacks.
#include "IcelandWakeScan.h"
#include <assert.h>
#include <stddef.h>

enum { NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP };
enum { kEvScanDone = 10, kEvScanCacheUpdated = 15, kAssocFailed = 2 };
using thread_call_param_t = void *;
struct nw_wifi_status { unsigned state; };
struct nw_bss_info { unsigned age_ms; };

static bool radio = true, intentional, joining, closing, locked;
static unsigned state, offered, submissions, linkDown, kicked, msi, marked, notices[16];
static uint32_t scheduled;
static nw_bss_info entries[] = {{60001}, {90000}, {60000}};
static IcelandWakeScan gScan;
static unsigned gScanCursor, gWakeRecovery = 3, gAssocResult, gAir;
static bool *gScanLock = &locked;

struct ScanGuard {
    ScanGuard() { assert(!locked); locked = true; }
    ~ScanGuard() { assert(locked); locked = false; }
};
static bool powered() { return radio; }
static bool mayRecover() { return radio && !intentional && !joining; }
static void nw_wifi_status_get(nw_wifi_status *s) { s->state = state; }
static bool nw_wifi_teardown_pending() { return closing; }
static int nw_wifi_scan(const void *name, unsigned length) {
    assert(locked && mayRecover() && !name && !length && state == NW_STA_IDLE && !closing);
    ++submissions;
    return 0;
}
static void deferScan(unsigned call, uint32_t token, unsigned ms) {
    assert(locked && call == gWakeRecovery && token && ms == 250);
    scheduled = token;
}
static int nw_wifi_bss_count() { return static_cast<int>(offered); }
static int nw_wifi_bss_get(int i, nw_bss_info *b) { *b = entries[i]; return 0; }
static bool sheng_wifi_held_stale(uint32_t age) { return age > 60000; }
static uint64_t continuous_ms() { return 1234; }
static void sheng_wifi_air_mark(unsigned *, uint32_t *, uint32_t, uint64_t) { assert(locked); ++marked; }
static void post_event(unsigned type, const void *, size_t) { assert(!locked && type < 16); ++notices[type]; }
static void post_link_down(bool involuntary, int) {
    assert(!locked && involuntary && mayRecover() && state == NW_STA_IDLE);
    ++linkDown;
}
static void sheng_wifi_wake() { assert(!locked); ++kicked; }
static void runtime_wake() { assert(!locked); ++msi; }
static void (*iceland_wifi_runtime_wake)() = runtime_wake;

#include "callbacks.inc"

static void fire(uint32_t token) {
    wake_scan(nullptr, reinterpret_cast<void *>(static_cast<uintptr_t>(token)));
}
static void tick() {
    assert(scheduled);
    uint32_t id = scheduled;
    scheduled = 0;
    fire(id);
}
static void suspendAndResume(unsigned from, unsigned to) {
    state = from;
    iceland_wifi_net_sleep(true);
    state = to;
    iceland_wifi_net_sleep(false);
}

int main() {
    assert(!freshResults());
    offered = 2;
    assert(!freshResults());
    offered = 3;
    assert(freshResults());

    // UP link disappearing while asleep. Reconcile exactly once after teardown.
    suspendAndResume(NW_STA_UP, NW_STA_IDLE);
    uint32_t stale = scheduled;
    closing = true;
    tick();
    assert(!linkDown && !submissions);
    closing = false;
    tick();
    fire(stale);
    assert(msi == 1 && kicked == 1 && linkDown == 1 && submissions == 1);
    on_scan_done(1);
    on_scan_cache_updated();
    on_scan_cache_updated();
    assert(marked == 1 && notices[10] == 1 && notices[15] == 1);

    // Connected, joining or intentionally disconnected. Never force a drop.
    suspendAndResume(NW_STA_UP, NW_STA_UP);
    for (unsigned i = 0; i < 13; ++i) tick();
    assert(!scheduled && linkDown == 1 && submissions == 1);
    suspendAndResume(NW_STA_UP, NW_STA_AUTH);
    tick();
    assert(!scheduled);
    suspendAndResume(NW_STA_UP, NW_STA_IDLE);
    joining = true;
    tick();
    joining = false;
    intentional = true;
    suspendAndResume(NW_STA_UP, NW_STA_IDLE);
    assert(!scheduled);
    intentional = false;
    suspendAndResume(NW_STA_UP, NW_STA_IDLE);
    radio = false;
    tick();
    unsigned before = msi;
    suspendAndResume(NW_STA_UP, NW_STA_OFF);
    assert(!scheduled && before == msi && linkDown == 1 && submissions == 1);
    radio = true;

    // A callback from a previous cycle must not consume the next token.
    suspendAndResume(NW_STA_UP, NW_STA_IDLE);
    stale = scheduled;
    suspendAndResume(NW_STA_IDLE, NW_STA_IDLE);
    assert(scheduled != stale);
    fire(stale);
    assert(submissions == 1);
    tick();
    assert(submissions == 2 && linkDown == 1);
    on_scan_done(0);
    on_scan_cache_updated();
    assert(marked == 1 && notices[15] == 1);

    // Cached completion, directed scan, overlapping sweep, successful sweep.
    uint32_t cached = gScan.cache();
    assert(cached && !gScan.cache());
    const uint32_t band[] = {5180, 5200};
    gScan.submitted(false, band, 2);
    cached_scan_done(nullptr, reinterpret_cast<void *>(static_cast<uintptr_t>(cached)));
    assert(gScan.active && notices[10] == 2);
    on_scan_done(1);
    on_scan_cache_updated();
    assert(marked == 1 && notices[15] == 2);
    gScan.submitted(true, nullptr, 0);
    gScan.submitted(true, band, 2);
    on_scan_done(1);
    assert(marked == 1);
    gScan.submitted(true, band, 2);
    assert(gScan.count == 2 && gScan.channels[0] == 5180);
    on_scan_done(1);
    assert(marked == 2);
    cached = gScan.cache();
    gScan.cancelWake();
    assert(cached && gScan.cachedDone(cached));
    const unsigned n = notices[10];
    cached = gScan.cache();
    assert(cached);
    iceland_wifi_net_sleep(true);
    cached_scan_done(nullptr, reinterpret_cast<void *>(static_cast<uintptr_t>(cached)));
    on_scan_done(1);
    on_scan_cache_updated();
    assert(notices[10] == n && notices[15] == 2);
}
