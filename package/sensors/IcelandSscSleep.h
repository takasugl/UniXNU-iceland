// SPDX-License-Identifier: BSD-2-Clause-Patent
// Carry sleep transitions from the power thread to the GLINK worker without
// losing an entire sleep/wake pair to scheduling or a temporarily stopped link.
#pragma once
#include <stdint.h>

class IcelandSscSleep {
    uint32_t state = 0;
    uint32_t applied = 0;

public:
    void set(bool asleep) {
        uint32_t current = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
        for (;;) {
            if (bool(current & 1u) == asleep) return;
            const uint32_t next = ((current + 2u) & ~1u) | uint32_t(asleep);
            if (__atomic_compare_exchange_n(&state, &current, next, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return;
        }
    }

    bool transition(bool &asleep) {
        const uint32_t current = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
        if (current == applied) return false;
        applied = current;
        asleep = bool(current & 1u);
        return true;
    }
};
