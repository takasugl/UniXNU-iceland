// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>

// One sample per status interval on the wireless worker. No timer can run
// after a reassociation. TX counts queue acceptance, not firmware completion.
struct IcelandRxWatch {
    enum Action { None, Repoll, Rejoin };
    uint64_t previous=0, session=0, since=0, lastJoin=0;
    uint32_t rx=0, tx=0, scans=0;
    bool polled=false;
    Action check(uint64_t now, bool up, uint64_t owner, uint32_t scanCount,
                 uint32_t received, uint32_t sent) {
        const bool reset=!up || !owner || owner!=session || scans!=scanCount ||
            rx!=received || now<=previous || now-previous>10000;
        const bool sending=sent!=tx;
        previous=now; session=up?owner:0; scans=scanCount; rx=received; tx=sent;
        if (reset || !sending) { since=0; polled=false; return None; }
        if (!since) since=now;
        if (!polled && now-since>=5000) { polled=true; return Repoll; }
        if (polled && now-since>=10000 && (!lastJoin || now-lastJoin>=30000)) {
            lastJoin=now; since=0; polled=false;
            return Rejoin;
        }
        return None;
    }
};
