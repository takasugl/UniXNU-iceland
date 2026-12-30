// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "../common/IcelandSmmuBypass.h"

namespace IcelandSensorDma {
// Slice of the existing OPD2513 1 MiB ADT reservation. Playback and capture
// occupy the first two 64 KiB. Never use heap pages or an address override.
constexpr uint64_t base = 0xac020000ULL;
constexpr uint32_t size = 0x40000u;
static_assert(base + size <= 0xac100000ULL, "outside board DMA reservation");
constexpr uint16_t ids[] = {0x1003, 0x1043};
constexpr uint16_t masks[] = {0x80, 0x20};

// This range is mapped write-combining. A compiler-generated memset may use
// DC ZVA, which is not permitted on that mapping and raises an early panic.
// The out-of-line helper uses ordinary volatile stores so this translation
// unit keeps the same code layout as the previously audited driver.
extern "C" void iceland_sensor_dma_zero(uint8_t *dst, uint32_t bytes);
extern "C" void iceland_sensor_dma_copy(uint8_t *dst, const uint8_t *src,
                                       uint32_t bytes);

// Only extend an already prepared audio bank. Do not change global or bank
// controls. Require a match for all four audio streams before adding sensors.
inline bool route(const smmu_io &io) {
    const uint16_t audio[] = {0x1001, 0x1081, 0x1041, 0x1061};
    for (auto id : audio) {
        auto a = smmu_plan_bypass(&io, id, base, size);
        if (a.error || !a.bank_ready || !a.reuse) return false;
    }
    smmu_plan plans[2] = {};
    uint32_t old[2] = {};
    unsigned installed = 0;
    for (unsigned i = 0; i < 2; ++i) {
        auto &p = plans[i];
        p = smmu_plan_bypass_masked(&io, ids[i], masks[i], base, size);
        if (p.error || !p.bank_ready) break;
        if (!p.reuse) {
            if (io.rd(io.ctx, 0x800 + 4 * p.slot)) break;
            old[i] = io.rd(io.ctx, 0xc00 + 4 * p.slot);
        }
        ++installed;
        if (smmu_configure_bypass_masked(&io, &p, ids[i], masks[i])) break;
        if (i == 1) return true;
    }
    while (installed) {
        unsigned i = --installed;
        const auto &p = plans[i];
        if (p.reuse) continue;
        const unsigned reg = 0x800 + 4 * p.slot;
        const auto value = io.rd(io.ctx, reg);
        const uint32_t match = 0x80000000u | (uint32_t(masks[i]) << 16) | ids[i];
        if ((value == match || !value) && io.rd(io.ctx, reg + 0x400) == p.bank) {
            if (value) io.wr(io.ctx, reg, 0);
            if (!io.rd(io.ctx, reg)) io.wr(io.ctx, reg + 0x400, old[i]);
        }
    }
    return false;
}
}
