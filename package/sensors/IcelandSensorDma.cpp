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

extern "C" void iceland_sensor_dma_copy(uint8_t *dst, const uint8_t *src,
                                       uint32_t bytes) {
    volatile uint8_t *out = dst;
    volatile const uint8_t *in = src;
    uint32_t i = 0;
    while (i < bytes && ((uintptr_t)(out + i) & 7u)) {
        out[i] = in[i];
        ++i;
    }
    for (; i + 8u <= bytes; i += 8u) {
        uint64_t value = 0;
        for (unsigned j = 0; j < 8; ++j)
            value |= uint64_t(in[i + j]) << (8u * j);
        *reinterpret_cast<volatile uint64_t *>(out + i) = value;
    }
    for (; i < bytes; ++i) out[i] = in[i];
}
