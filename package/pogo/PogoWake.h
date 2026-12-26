// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>
// OPD2513 live FDT serial@1990000, GIC_SPI 586, IRQ_TYPE_LEVEL_HIGH.
constexpr uint32_t kPogoWakeIntid = 32u + 586u;

// Called with IRQs masked. Never deliver a wake keystroke as text, and
// never call HID, timers, logging or allocators from the sleep loop.
struct PogoWakeFilter {
    uint8_t data[138];
    unsigned sync, used, size;
    static bool input(const uint8_t *p, unsigned n, unsigned cmd) {
        if (cmd == 1 && n == 8) {
            if (p[0]) return true;
            for (unsigned i=2; i<8; ++i) if (p[i] > 3) return true;
        }
        if (cmd == 2 && n == 4) return (p[0]|p[1]|p[2]|p[3]) != 0;
        if (cmd != 3 || n < 2) return false;
        const unsigned count = p[n-2];
        if (count > 5 || n < 5*count+2) return false;
        if (p[n-1] & 3) return true;
        for (unsigned i=0; i<count; ++i) {
            const uint8_t *c=p+5*i;
            if ((c[0]&3)==3 && (c[0]>>4)<10 &&
                (c[1]+256u*c[2])<=2560 && (c[3]+256u*c[4])<=1440) return true;
        }
        return false;
    }
    bool byte(uint8_t v, uint16_t (*checksum)(const uint8_t*,uint32_t)) {
        if (!used) {
            if (v==0x55) { if (sync<4) ++sync; return false; }
            if (sync==4 && (v==0xf1 || v==0xf2)) { data[used++]=v; size=0; }
            sync=0;
            return false;
        }
        data[used++]=v;
        if (used==5) {
            size=10u+v;
            if (size>sizeof(data)) { used=0; return false; }
        }
        if (!size || used<size) return false;
        used=0;
        return data[1]==0xa1 && data[2]==0xa2 && data[size-3]==0xfe &&
            data[size-2]==0xaa && data[size-1]==0xaa &&
            checksum(data,size-5)==((uint16_t(data[size-5])<<8) | data[size-4]) &&
            input(data+5,data[4],data[3]);
    }
};
