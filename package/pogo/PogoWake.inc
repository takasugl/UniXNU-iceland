// SPDX-License-Identifier: BSD-2-Clause-Patent
// Sleep-only interrupt for the polled GENI receiver. The worker publishes
// its retained mapping only for the lifetime of an active RX session.
constexpr uint32_t kWakeMaster=0x614, kWakeSecondary=0x644, kWakeGate=0xe1c;
constexpr uint32_t kWakeLast=1u<<27, kWakeSecondaryFlag=1u<<31;
static uintptr_t wakeRx;
static uint32_t wakeRegistered, wakeFault;
static struct {
    uintptr_t base;
    uint32_t gate, master, secondary;
    PogoWakeFilter filter;
} sleepingRx;

// No RX interrupt is expected outside the masked sleep loop. Quarantine a
// stray level IRQ instead of dereferencing an expired worker mapping.
void strayRxIrq(void *) {
    __atomic_store_n(&wakeFault,1u,__ATOMIC_RELEASE);
    if (armcpu_spi_mask) (void)armcpu_spi_mask(kPogoWakeIntid,true);
}

void publishRxForSleep(uintptr_t base) {
    unsigned requested=0;
    if (!PE_parse_boot_argn("pogo-w",&requested,sizeof(requested)) || requested!=1 ||
        !armcpu_spi_attach || !armcpu_spi_mask || __atomic_load_n(&wakeFault,__ATOMIC_ACQUIRE)) return;
    // Do not take over a running IRQ configuration.
    if ((rd32(base,kWakeGate)&12u) && (rd32(base,kWakeMaster) || rd32(base,kWakeSecondary))) {
        iceland_power_log("iceland-pogo: wake IRQ already configured, keeping polling\n");
        return;
    }
    if (!wakeRegistered) {
        uint32_t flags=0;
        const int rc=armcpu_spi_attach(kPogoWakeIntid,false,strayRxIrq,nullptr,&flags,nullptr);
        iceland_power_log("iceland-pogo: wake attach intid=%u rc=%x flags=%x\n",kPogoWakeIntid,rc,flags);
        if (rc || (flags&7u)!=3u) {
            if (!rc) (void)armcpu_spi_mask(kPogoWakeIntid,true);
            return;
        }
        wakeRegistered=1;
    }
    __atomic_store_n(&wakeRx,base,__ATOMIC_RELEASE);
}

bool consumeWakeRx() {
    const uintptr_t base=sleepingRx.base;
    if (!base) return false;
    const uint32_t irq=rd32(base,kGeniSIrqSt);
    const uint32_t fifo=rd32(base,kGeniRxFifoSt);
    unsigned words=fifo&0x01ffffffu;
    const uint32_t tail=(fifo&(1u<<31)) ? ((fifo>>28)&7u) : 0;
    if (words>256) { strayRxIrq(nullptr); return false; }
    bool input=false;
    while (words) {
        --words;
        uint32_t word=rd32(base,kGeniRxFifo);
        unsigned count=(!words && tail && tail<4) ? tail : 4;
        for (unsigned i=0;i<count;++i)
            if (sleepingRx.filter.byte(uint8_t(word>>(8*i)),crc16)) input=true;
    }
    if (irq) wr32(base,kGeniSIrqClr,irq);
    wr32(base,kGeniMIrqClr,kWakeSecondaryFlag);
    return input;
}

void prepareWakeRx() {
    const uintptr_t base=__atomic_load_n(&wakeRx,__ATOMIC_ACQUIRE);
    if (!base || __atomic_load_n(&wakeFault,__ATOMIC_ACQUIRE) ||
        !(rd32(base,kGeniStatus)&(1u<<12)) || (rd32(base,kGeniStatus)&1u)) return;
    sleepingRx.base=base;
    sleepingRx.gate=rd32(base,kWakeGate);
    sleepingRx.master=rd32(base,kWakeMaster);
    sleepingRx.secondary=rd32(base,kWakeSecondary);
    (void)consumeWakeRx(); // discard input queued before the sleep boundary
    sleepingRx.filter={};
    wr32(base,kWakeMaster,kWakeSecondaryFlag);
    wr32(base,kWakeSecondary,kWakeLast);
    wr32(base,kWakeGate,sleepingRx.gate|12u);
}

void restoreWakeRx() {
    const uintptr_t base=sleepingRx.base;
    if (!base) return;
    wr32(base,kWakeGate,sleepingRx.gate&~12u);
    wr32(base,kWakeSecondary,sleepingRx.secondary);
    wr32(base,kWakeMaster,sleepingRx.master);
    wr32(base,kWakeGate,sleepingRx.gate);
    sleepingRx={};
}
