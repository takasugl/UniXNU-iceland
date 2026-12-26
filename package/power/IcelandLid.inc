// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8850P WFI only. The independent power button remains available. Do not
// program a regulator, PDC, a pin mux, or claim another driver's summary.
static uint32_t lidState, lidFault, lidSuspending, lidLastWake, lidEntries;
static bool lidAttached, lidArmed, lidWasClosed;
static uint32_t lidOriginal, lidResume, lidReject;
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
    // No enabled AP interrupt is expected on the summary while awake.
    __atomic_store_n(&lidFault, 1u, __ATOMIC_RELEASE);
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
}
// IRQs masked, boot CPU only. Called after the normal TLMM save pass.
static void lidArm() {
    if (!lidHealthy() || !__atomic_load_n(&lidState,__ATOMIC_ACQUIRE)) return;
    lidOriginal=gSavedCfg[IcelandLid::pin];
    const uint32_t sample=lidRead();
    if (sample==IcelandLid::Unknown || IcelandLid::occupied(lidOriginal)) {
        __atomic_store_n(&lidFault,3u,__ATOMIC_RELEASE);
        return;
    }
    lidWasClosed=iceland_lid_closed() || sample==IcelandLid::Closed;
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
    uint32_t prior=~0u, priorPogo=~0u, priorWake=~0u, priorLevel=~0u;
    IOPMrootDomain *root=IOService::getPMRootDomain();
    if (!root) return;
    root->setProperty("OPDLidReject",lidReject,32);
    for (;;) {
        processBoardResume(root);
        if (__atomic_load_n(&lidSuspending,__ATOMIC_ACQUIRE)) { IOSleep(100); continue; }
        const uint32_t raw=lidRead();
        const bool power=iceland_buttons_irq_ready && iceland_buttons_irq_ready();
        const bool good=lidHealthy() && power && armcpu_sleep_psci_control(0,0)==0;
        const uint32_t reported=__atomic_load_n(&lidState,__ATOMIC_ACQUIRE);
        if (sensor.stable!=reported) { sensor.stable=reported; sensor.pending=IcelandLid::Unknown; }
        const bool closed=reported==IcelandLid::Closed;
        const uint32_t change=sensor.observe(sleepNowMs(),raw,good || closed);
        if (change==IcelandLid::Open) {
            const uint32_t old=__atomic_exchange_n(&lidState,change,__ATOMIC_ACQ_REL);
            root->receivePowerNotification(kIOPMClamshellOpened | (old==IcelandLid::Closed ? kLidUserInput : 0u));
            if (!old) root->receivePowerNotification(kIOPMEnableClamshell);
            if (old==IcelandLid::Closed) {
                iceland_sleep_exit_dark_charge("cover open");
                root->requestUserActive(root,"iceland cover open");
            }
        } else if (change==IcelandLid::Closed && good) {
            __atomic_store_n(&lidState,change,__ATOMIC_RELEASE);
            root->receivePowerNotification(kIOPMClamshellClosed);
        }
        const uint32_t flags=raw | (__atomic_load_n(&lidState,__ATOMIC_ACQUIRE)<<2) |
            (lidAttached?16u:0u) | (power?32u:0u) | (good?64u:0u) |
            (__atomic_load_n(&lidFault,__ATOMIC_ACQUIRE)<<8);
        const uint32_t pogo=iceland_pogo_power_status ? iceland_pogo_power_status() : 0;
        const uint32_t wake=__atomic_load_n(&lidLastWake,__ATOMIC_ACQUIRE);
        const uint32_t ctl=gTlmmVa ? *lidReg(0) : ~0u;
        if (flags!=prior) { root->setProperty("OPDLidStatus",flags,32); prior=flags; }
        if (ctl!=priorLevel) { root->setProperty("OPDLidControl",ctl,32); priorLevel=ctl; }
        if (pogo!=priorPogo) { root->setProperty("OPDPogoPower",pogo,32); priorPogo=pogo; }
        if (wake!=priorWake) { root->setProperty("OPDLastWake",wake,32); priorWake=wake; }
        IOSleep(good ? (sensor.pending!=sensor.stable ? 40 : 100) : 500);
    }
}
