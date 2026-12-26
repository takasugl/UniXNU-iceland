#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host checks for the OPD2513 cover and dock power policy. No device I/O."""
import subprocess, tempfile
from pathlib import Path
script=Path(__file__).resolve()
pkg=script.parents[2]
src=r'''
#include <cassert>
#include <cstdio>
#include <cstdint>
#include <initializer_list>
#include "power/IcelandLid.h"
#include "pogo/PogoLamp.h"
using L=IcelandLid;
constexpr unsigned kTlmmPins=218, kTlmmStride=4096, kIntrEnable=1;
uint32_t regs[kTlmmPins*1024], gSavedCfg[kTlmmPins];
uintptr_t gTlmmVa=(uintptr_t)regs;
bool gTlmmPass=true, reject=false, masked=false;
int psci=0;
uint32_t route=3;
bool pinUsable(unsigned i) { return i<kTlmmPins && i!=36; }
uint32_t *pinIntrCfg(unsigned i) { assert(pinUsable(i)); return regs+1024*i+2; }
void barrier(){}
int armcpu_sleep_psci_control(int,int) { return psci; }
int armcpu_spi_attach(unsigned id,bool edge,void (*)(void *),void *,uint32_t *flags,uint64_t *) {
    assert(id==240 && !edge); *flags=route; return reject?-1:0;
}
int armcpu_spi_mask(unsigned id,bool disable) { assert(id==240); masked=disable; return 0; }
bool iceland_lid_closed();
'''
src+=(pkg/'power/IcelandLid.inc').read_text().split('// Normal kernel thread only.')[0]
src+=r'''
bool iceland_lid_closed() { return lidState==L::Closed; }
int main() {
    assert(L::input(0) && L::input(0x1800) && !L::input(0x800));
    assert(!L::input(0x200) && !L::input(4) && !L::input(~0u));
    for (unsigned i=0;i<65536;i++) {
        for (bool closed:{false,true}) {
            auto v=L::config(i,closed);
            assert((v&~L::owned)==(i&~L::owned));
            assert((v&L::owned)==(closed?0x312u:0x31eu));
        }
    }
    L lid;
    for(unsigned i=0;i<10000;++i) assert(!lid.observe(i,L::Closed,true));
    assert(!lid.observe(10000,L::Open,true));
    assert(lid.observe(10030,L::Open,true)==L::Open);
    assert(!lid.observe(10100,L::Closed,true));
    assert(!lid.observe(10189,L::Closed,true));
    assert(!lid.observe(10190,L::Open,true));
    assert(!lid.observe(10200,L::Closed,true));
    assert(!lid.observe(10299,L::Closed,false));
    assert(!lid.observe(10300,L::Closed,true));
    assert(lid.observe(10390,L::Closed,true)==L::Closed);
    assert(!lid.observe(10400,L::Open,true));
    assert(lid.observe(10430,L::Open,true)==L::Open);
    constexpr unsigned old=0x742;
    *lidReg(0)=0x1800; *lidReg(4)=1;
    *lidReg(8)=gSavedCfg[L::pin]=old;
    regs[36*1024+2]=0x301;
    *pinIntrCfg(20)=0x301; assert(!lidAttach()); *pinIntrCfg(20)=0;
    *lidReg(8)=old|128; assert(!lidAttach()); *lidReg(8)=old;
    psci=1; assert(!lidAttach()); psci=0;
    reject=true; assert(!lidAttach()); reject=false;
    assert(lidAttach() && *lidReg(8)==old);
    lidAttached=true;
    lidArm(); assert(!lidArmed);
    for(int i=0;i<1000;++i) {
        lidState=L::Open;
        lidArm(); assert(lidArmed && !lidWasClosed && (*lidReg(8)&L::owned)==0x31f);
        *lidReg(12)=1; assert(!lidWakeEdge());
        *lidReg(4)=0; *lidReg(12)=1; assert(!lidWakeEdge());
        *lidReg(4)=1; *lidReg(12)=1; assert(lidWakeEdge());
        lidDisarm(); assert(!lidArmed && *lidReg(8)==old);
        lidState=L::Closed; *lidReg(4)=0;
        lidArm(); assert(lidArmed && lidWasClosed && (*lidReg(8)&L::owned)==0x313);
        *lidReg(12)=1; assert(!lidWakeEdge());
        *lidReg(4)=1; *lidReg(12)=1; assert(lidWakeEdge());
        lidDisarm(); assert(!lidArmed && *lidReg(8)==old && *lidReg(12)==0);
        lidArm(); assert(lidWasClosed); // reopened during the suspend handoff
        *lidReg(12)=1; assert(lidWakeEdge()); lidDisarm();
    }
    lidUnexpected(nullptr); assert(masked && !lidHealthy()); lidArm(); assert(!lidArmed);
    for(unsigned saved:{0,25,50,75,100}) {
        PogoLamp lamp;
        lamp.update(1,0,false,saved,0,0,0);
        assert(!lamp.ready(300,0,true) && lamp.ready(301,0,true));
        lamp.record(301,0,true);
        lamp.update(302,1,true,saved,0,0,0);
        assert(lamp.level==0 && lamp.ready(302,1,true) && !lamp.ready(302,1,false));
        lamp.record(302,1,false);
        assert(!lamp.ready(325,2,true) && lamp.ready(326,2,true));
        lamp.record(326,2,false);
        lamp.record(350,2,false); assert(!lamp.ready(400,2,true));
        lamp.update(401,2,true,saved,0,0,3); assert(lamp.level==0);
        lamp.update(410,2,false,saved,0,0,3);
        assert(lamp.level==saved && lamp.ready(460,4,true));
        lamp.record(460,4,true); assert(!lamp.ready(1000,5,true));
    }
    puts("PASS 1000 cover cycles incl. manual sleep, handoff and restore, pin ownership, debounce, 5 lamp levels and stale replies.");
}
'''
with tempfile.TemporaryDirectory() as d:
    exe=Path(d)/'policy'
    subprocess.run(['clang++','-std=c++17','-Wall','-Wextra','-Werror','-Wno-pointer-bool-conversion',
      '-Wno-unused-variable','-fsanitize=address,undefined','-fno-sanitize-recover=all','-O1',
      '-I',pkg,'-x','c++','-','-o',exe],input=src,text=True,check=True)
    subprocess.run([exe],check=True)
