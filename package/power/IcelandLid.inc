// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8850P WFI only. The independent power button remains available. Do not
// program a regulator, PDC, a pin mux, or claim another driver's summary.
static uint32_t lidState, lidFault, lidSuspending, lidLastWake, lidEntries;
static bool lidAttached, lidArmed, lidWasClosed;
static uint32_t lidOriginal, lidResume, lidReject;
static uint32_t lidTail, lidTailCount;
static constexpr uint32_t kLidSuspendClosed=2;
static volatile uint32_t *lidReg(unsigned off) {
    return reinterpret_cast<volatile uint32_t *>(gTlmmVa + IcelandLid::pin*kTlmmStride + off);
}
static uint32_t lidRead() {
    if (!gTlmmVa || !IcelandLid::input(*lidReg(0))) return IcelandLid::Unknown;
    return (*lidReg(4)&1u) ? IcelandLid::Open : IcelandLid::Closed;
}
static bool lidHealthy() {
    return lidAttached && !__atomic_load_n(&lidFault, __ATOMIC_ACQUIRE);
}
static void lidUnexpected(void *) {
    // ArmCpu observes a wake through HPPIR without acknowledging it. Allow
    // one normal IRQ/EOI after a cover wake, only with GPIO98 restored and
    // deasserted. A retrigger, a live pin or any other IRQ fails closed.
    if (__atomic_exchange_n(&lidTail,0u,__ATOMIC_ACQ_REL) && lidHealthy() &&
        ((*lidReg(8)^lidOriginal)&IcelandLid::owned)==0 && !(*lidReg(12)&1u)) {
        __atomic_fetch_add(&lidTailCount,1u,__ATOMIC_RELAXED);
        return;
    }
    uint32_t ok=0;
    __atomic_compare_exchange_n(&lidFault,&ok,1u,false,__ATOMIC_RELEASE,__ATOMIC_RELAXED);
    if (armcpu_spi_mask) (void)armcpu_spi_mask(IcelandLid::intid, true);
}
static bool lidWrite(uint32_t v) {
    *lidReg(8)=v;
    barrier();
    return ((*lidReg(8)^v)&IcelandLid::owned)==0;
}
static void lidAck() {
    *lidReg(12)=0; // Kaanapali intr_ack_high is unset
    barrier();
}
static bool lidRefuse(uint32_t code) { lidReject=code; return false; }
static bool lidAttach() {
    if (!gTlmmPass || !gTlmmVa || !pinUsable(IcelandLid::pin) || !armcpu_spi_attach ||
        !armcpu_spi_mask || !armcpu_sleep_psci_control || armcpu_sleep_psci_control(0,0)!=0 ||
        lidRead()==IcelandLid::Unknown) return lidRefuse(1);
    for (unsigned i=0; i<kTlmmPins; ++i) {
        if (pinUsable(i) && IcelandLid::otherAp(*pinIntrCfg(i))) return lidRefuse(0x100u+i);
    }
    // Check that the route is writable first, with the interrupt disabled.
    const uint32_t old=*lidReg(8);
    if (IcelandLid::occupied(old) || (*lidReg(12)&1u)) return lidRefuse(2);
    const bool writable=lidWrite(IcelandLid::config(old,false));
    const bool restored=lidWrite(old);
    if (!writable || !restored) return lidRefuse(3);
    uint32_t flags=0;
    const int rc=armcpu_spi_attach(IcelandLid::intid,false,lidUnexpected,nullptr,&flags,nullptr);
    if (rc) return lidRefuse(4);
    if ((flags&7u)!=3u) { lidUnexpected(nullptr); return lidRefuse(5); }
    return true;
}
static void lidDisarm() {
    if (!lidArmed) return;
    (void)lidWrite(*lidReg(8)&~kIntrEnable);
    lidAck();
    if (!lidWrite(lidOriginal)) __atomic_store_n(&lidFault, 2u, __ATOMIC_RELEASE);
    lidArmed=false;
    if (gWakeSource==WakeLid && lidHealthy() && !(*lidReg(12)&1u))
        __atomic_store_n(&lidTail,1u,__ATOMIC_RELEASE);
}
// IRQs masked, boot CPU only. Called after the normal TLMM save pass.
static void lidArm() {
    __atomic_store_n(&lidTail,0u,__ATOMIC_RELEASE);
    if (!lidHealthy() || !__atomic_load_n(&lidState,__ATOMIC_ACQUIRE)) return;
    lidOriginal=gSavedCfg[IcelandLid::pin];
    const uint32_t sample=lidRead();
    if (sample==IcelandLid::Unknown || IcelandLid::occupied(lidOriginal)) {
        __atomic_store_n(&lidFault,3u,__ATOMIC_RELEASE);
        return;
    }
    lidWasClosed=iceland_lid_closed() || sample==IcelandLid::Closed ||
        __atomic_load_n(&lidSuspending,__ATOMIC_ACQUIRE)==kLidSuspendClosed;
    lidArmed=true;
    const uint32_t cfg=IcelandLid::config(lidOriginal,lidWasClosed);
    if (lidWrite(cfg)) {
        lidAck();
        if (lidWrite(cfg | kIntrEnable)) return;
    }
    lidDisarm();
    __atomic_store_n(&lidFault,4u,__ATOMIC_RELEASE);
}
static bool lidWakeEdge() {
    if (!lidArmed || !(*lidReg(12)&1u)) return false;
    lidAck();
    const uint32_t level=lidRead();
    if (level==IcelandLid::Closed) lidWasClosed=true;
    return level==IcelandLid::Open && lidWasClosed;
}

// Normal kernel thread only. All IOPM calls, allocations, diagnostics and
// debounce delays stay outside the masked platform sleep path.
// IOPMPrivate.h: kIOPMSetValue makes a live reopen report user activity
// after clearing the closed-lid veto. Never set it for the boot sample.
static constexpr uint32_t kLidUserInput=1u<<16;
static void beginLidSuspend(IOPMrootDomain *root) {
    // IOPM publishes the reason before notifying us. Preserve the level-high
    // fallback if the cover opens while a clamshell sleep is still queued.
    bool closed=iceland_lid_closed();
    if (!closed && lidAttached && root) {
        OSObject *reason=root->copyProperty(kRootDomainSleepReasonKey);
        OSString *title=OSDynamicCast(OSString,reason);
        closed=title && title->isEqualTo(kIOPMClamshellSleepKey);
        OSSafeReleaseNULL(reason);
    }
    __atomic_store_n(&lidSuspending,closed ? kLidSuspendClosed : 1u,__ATOMIC_RELEASE);
}
static void processBoardResume(IOPMrootDomain *root) {
    if (!root || !__atomic_exchange_n(&lidResume,0u,__ATOMIC_ACQ_REL)) return;
    if (lidAttached && (iceland_lid_closed() || gWakeSource==WakeLid) &&
        lidRead()==IcelandLid::Open) {
        __atomic_store_n(&lidState,IcelandLid::Open,__ATOMIC_RELEASE);
        root->receivePowerNotification(kIOPMClamshellOpened | kLidUserInput);
        root->requestUserActive(root,"iceland cover open");
    } else if (gWakeSource==WakePogo && !iceland_lid_closed()) {
        root->requestUserActive(root,"iceland pogo");
    }
}

static void lidWorker() {
    IcelandLid sensor{};
    uint64_t refreshAt=0;
    uint32_t prior=~0u, priorPogo=~0u, priorWake=~0u, priorLevel=~0u;
    IOPMrootDomain *root=IOService::getPMRootDomain();
    if (!root) return;
    root->setProperty("OPDLidReject",lidReject,32);
    for (;;) {
        processBoardResume(root);
        const bool suspending=__atomic_load_n(&lidSuspending,__ATOMIC_ACQUIRE)!=0;
        // App acknowledgements may take seconds. Continue reporting a
        // debounced reopen until the CPU actually enters platform sleep.
        if (suspending && !iceland_lid_closed()) { IOSleep(100); continue; }
        if (!suspending) __atomic_store_n(&lidTail,0u,__ATOMIC_RELEASE);
        const uint32_t raw=lidRead();
        const bool power=iceland_buttons_irq_ready && iceland_buttons_irq_ready();
        const bool good=lidHealthy() && power && armcpu_sleep_psci_control(0,0)==0;
        const uint32_t reported=__atomic_load_n(&lidState,__ATOMIC_ACQUIRE);
        if (sensor.stable!=reported) { sensor.stable=reported; sensor.pending=IcelandLid::Unknown; }
        const bool closed=reported==IcelandLid::Closed;
        const uint64_t now=sleepNowMs();
        const uint32_t change=sensor.observe(now,raw,good || closed);
        if (change==IcelandLid::Open) {
            const uint32_t old=__atomic_exchange_n(&lidState,change,__ATOMIC_ACQ_REL);
            if (old!=change)
                root->receivePowerNotification(kIOPMClamshellOpened | (old==IcelandLid::Closed ? kLidUserInput : 0u));
            if (!old) root->receivePowerNotification(kIOPMEnableClamshell);
            if (old==IcelandLid::Closed) {
                if (!suspending) iceland_sleep_exit_dark_charge("cover open");
                root->requestUserActive(root,"iceland cover open");
                refreshAt=now+6000;
            }
        } else if (change==IcelandLid::Closed && good && !suspending) {
            refreshAt=0;
            __atomic_store_n(&lidState,change,__ATOMIC_RELEASE);
            root->receivePowerNotification(kIOPMClamshellClosed);
        }
        if (suspending) { IOSleep(40); continue; }
        const uint32_t flags=raw | (__atomic_load_n(&lidState,__ATOMIC_ACQUIRE)<<2) |
            (lidAttached?16u:0u) | (power?32u:0u) | (good?64u:0u) |
            (__atomic_load_n(&lidFault,__ATOMIC_ACQUIRE)<<8);
        const uint32_t pogo=iceland_pogo_power_status ? iceland_pogo_power_status() : 0;
        const uint32_t wake=__atomic_load_n(&lidLastWake,__ATOMIC_ACQUIRE);
        const uint32_t ctl=gTlmmVa ? *lidReg(0) : ~0u;
        if (flags!=prior) { root->setProperty("OPDLidStatus",flags,32); prior=flags; }
        if (ctl!=priorLevel) { root->setProperty("OPDLidControl",ctl,32); priorLevel=ctl; }
        if (pogo!=priorPogo) { root->setProperty("OPDPogoPower",pogo,32); priorPogo=pogo; }
        if (wake!=priorWake) {
            root->setProperty("OPDLastWake",wake,32);
            root->setProperty("OPDLidTailCount",__atomic_load_n(&lidTailCount,__ATOMIC_RELAXED),32);
            if ((wake&15u)==WakeLid && !iceland_lid_closed()) refreshAt=now+6000;
            priorWake=wake;
        }
        // powerd reevaluates ~5 s after wake. Its mask may clear while the
        // lid is open without republishing the IOPM property. Re-sample once,
        // without a user tickle or overriding powerd / external display policy.
        if (refreshAt && now>=refreshAt) {
            refreshAt=0;
            if (good && raw==IcelandLid::Open && !iceland_lid_closed() &&
                root->getProperty(kAppleClamshellCausesSleepKey)==kOSBooleanFalse)
                root->receivePowerNotification(kIOPMClamshellOpened);
        }
        IOSleep(good ? (sensor.pending!=sensor.stable ? 40 : 100) : 500);
    }
}
