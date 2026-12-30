// SPDX-License-Identifier: BSD-2-Clause-Patent
// Adapted from UniXNU-sheng/package/ShengAlsHidCore.h and ShengAlsHidService.cpp.
/*
Copyright (c) 2026, UniXNU contributors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

Subject to the terms and conditions of this license, each copyright holder
and contributor hereby grants to those receiving rights under this license
a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable
(except for failure to satisfy the conditions of this license) patent
license to make, have made, use, offer to sell, sell, import, and otherwise
transfer this software, where such license applies only to those patent
claims, already acquired or hereafter acquired, licensable by such copyright
holder or contributor that are necessarily infringed by:

(a) their Contribution(s) (the licensed copyrights of copyright holders and
    non-copyrightable additions of contributors, in source or binary form)
    alone; or

(b) combination of their Contribution(s) with the work of authorship to
    which such Contribution(s) was added by such copyright holder or
    contributor, if, at the time the Contribution is added, such addition
    causes such combination to be necessarily infringed. The patent license
    shall not apply to any other combinations which include the
    Contribution.

Except as expressly stated above, no rights or licenses from any copyright
holder or contributor is granted under this license, whether expressly, by
implication, estoppel or otherwise.

DISCLAIMER

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
*/
#ifndef ICELAND_ALS_HID_H
#define ICELAND_ALS_HID_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void iceland_als_hid_init(void);
// Call once per SSC disconnect or new connection, before sending any samples.
void iceland_als_online(bool up);
void iceland_als_sample(uint32_t milliLux);

#ifdef __cplusplus
}

namespace IcelandAls {
constexpr uint32_t kDefaultIntervalUs = 250000u;
constexpr uint32_t kMaxMilliLux = 100000000u;

inline uint32_t intervalUs(uint32_t requested) {
    if (!requested) return kDefaultIntervalUs;
    if (requested < 50000u) return 50000u;
    return requested > 5000000u ? 5000000u : requested;
}

// One atomic word carries both the session and its latest reading. A new
// session, even a rapid down/up before the worker runs, invalidates old samples.
struct Reading {
    uint64_t bits;
    static constexpr uint64_t kOnline = 1ull << 31;
    static constexpr uint64_t kValid = 1ull << 30;
    bool online() const { return bits & kOnline; }
    bool valid() const { return online() && (bits & kValid); }
    uint32_t session() const { return static_cast<uint32_t>(bits >> 32); }
    uint32_t lux() const { return static_cast<uint32_t>(bits & (kValid - 1)); }
};

class Mailbox {
    uint64_t state = 0;

public:
    Reading read() const {
        return {__atomic_load_n(&state, __ATOMIC_ACQUIRE)};
    }

    // Only the SSC owner advances the session. Compare/exchange in sample()
    // keeps an in-flight reading from overwriting a concurrent disconnect.
    void reset(bool up) {
        uint64_t next = static_cast<uint64_t>(read().session() + 1u) << 32;
        __atomic_store_n(&state, next | (up ? Reading::kOnline : 0), __ATOMIC_RELEASE);
    }

    bool sample(uint32_t milliLux) {
        Reading prev = read();
        if (!prev.online() || milliLux > kMaxMilliLux) return false;
        const uint64_t lux = (milliLux + 500u) / 1000u;
        const uint64_t next = (prev.bits & ~(Reading::kValid - 1)) | Reading::kValid | lux;
        return __atomic_compare_exchange_n(&state, &prev.bits, next, false,
                                           __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
};

// Only new hardware samples drive dispatch. Do not synthesize a periodic
// report from the last reading if SSC has stopped sending data.
struct Filter {
    Reading last{};
    uint64_t lastUs = 0;

    bool due(Reading now, uint64_t us, uint32_t interval) const {
        return now.valid() && (last.bits != now.bits || us < lastUs || us - lastUs >= interval);
    }
    void sent(Reading now, uint64_t us) {
        last = now;
        lastUs = us;
    }
};

// Keep the same EDID Container ID as NativeLegacyDisplay::containerID on
// the built-in display. An external DP display has a separate container.
inline void containerID(uint64_t seed, char out[37]) {
    constexpr char label[] = "builtin-display-container";
    constexpr char hex[] = "0123456789ABCDEF";
    uint64_t h = 0xcbf29ce484222325ull;
    for (unsigned i = 0; i < 8; ++i)
        h = (h ^ ((seed >> (8 * i)) & 0xff)) * 0x100000001b3ull;
    unsigned pos = 0;
    for (unsigned half = 0; half < 2; ++half) {
        for (const char *c = label; *c; ++c)
            h = (h ^ static_cast<uint8_t>(*c)) * 0x100000001b3ull;
        h = (h ^ half) * 0x100000001b3ull;
        for (unsigned i = 0; i < 8; ++i) {
            unsigned n = half * 8 + i;
            uint8_t b = static_cast<uint8_t>(h >> (8 * i));
            if (n == 6) b = (b & 0x0f) | 0x50;
            if (n == 8) b = (b & 0x3f) | 0x80;
            if (n == 4 || n == 6 || n == 8 || n == 10) out[pos++] = '-';
            out[pos++] = hex[b >> 4];
            out[pos++] = hex[b & 0x0f];
        }
    }
    out[pos] = '\0';
}
}  // namespace IcelandAls
#endif  // __cplusplus
#endif  // ICELAND_ALS_HID_H
