// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "IcelandSensorDma.h"

extern "C" void iceland_sensor_dma_zero(uint8_t *dst, uint32_t bytes) {
    volatile uint8_t *out = dst;
    uint32_t i = 0;
    while (i < bytes && ((uintptr_t)(out + i) & 7u)) out[i++] = 0;
    for (; i + 8u <= bytes; i += 8u)
        *reinterpret_cast<volatile uint64_t *>(out + i) = 0ULL;
    for (; i < bytes; ++i) out[i] = 0;
}
