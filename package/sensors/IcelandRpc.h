// SPDX-License-Identifier: BSD-2-Clause-Patent
// One in-flight call per sensor session. Isolate the listener from device
// memory and use a separate metadata page for release after an error.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "IcelandVfs.h"
#include "IcelandSensorDma.h"
#include "QcomFastrpcListener.h"

struct IcelandRpc {
    enum Stage { Idle, Attach, Open, Register, Init, Next, Release, Stopped };
    static constexpr uint32_t releaseOff = 0x30000u;
    static constexpr uint32_t pd = QCOM_FASTRPC_PD_SENSORS;
    static constexpr int32_t client = 1;
    static constexpr uint64_t base = IcelandSensorDma::base;
    static_assert(FLIS_HEAP_MIN_BYTES == IcelandSensorDma::size &&
                  FLIS_IN_OFF + FLIS_IN_CAP <= releaseOff &&
                  releaseOff + 4096 <= IcelandSensorDma::size);
    QcomFastrpcListener listener;
    QcomFastrpcMsg msg;
    uint8_t *shadow;
    uint32_t output, handle, seq, payload;
    Stage stage;

    bool build(Stage target, uint32_t prev = 0, int32_t result = -1, uint32_t bytes = 0) {
        int rc = -1;
        payload = 0;
        if (!shadow || bytes > FLIS_PREV_CAP) return false;
        switch (target) {
        case Attach:
            rc = qcom_fastrpc_build_attach_sns(shadow, base, 1, client, &msg);
            break;
        case Open:
            rc = qcom_fastrpc_build_remotectl_open(shadow, base, 1, client, pd,
                                                    "adsp_default_listener", &output, &msg);
            break;
        case Register:
        case Init:
            rc = qcom_fastrpc_build_invoke0(shadow, base, 1, client, pd,
                       target == Init ? 3u : handle, target == Init ? 3u : 0u, &msg);
            break;
        case Next:
            payload = result == 0 ? bytes : 0;
            rc = qcom_flis_build_next2(&listener, shadow, base, client, pd, prev, result, payload, &msg);
            break;
        case Release:
            rc = qcom_fastrpc_build_attach_sns(shadow + releaseOff, base + releaseOff, 1, client, &msg);
            msg.sc = QCOM_FASTRPC_SCALARS(1u, 1u, 0u);
            break;
        default: return false;
        }
        if (rc) return false;
        msg.tid = 1001;
        msg.ctx = (uint64_t(++seq) << 16) | (uint64_t(target) << 8) | pd;
        stage = target;
        return true;
    }
    bool reply(int32_t rv, const uint8_t *dma) {
        if (stage == Release || stage == Idle || stage == Stopped) {
            stage = Stopped;
            return false;
        }
        if (rv) {
            if (stage != Attach) return build(Release);
            stage = Stopped;
            return false;
        }
        if (stage == Attach) return build(Open);
        if (stage == Open) {
            handle = qcom_flis_r32(dma + output);
            if (!handle || qcom_flis_r32(dma + output + 4)) return build(Release);
            return build(Register);
        }
        if (stage == Register) return build(Init);
        if (stage == Init) return build(Next);
        uint8_t args[16];
        IcelandSensorDma::iceland_sensor_dma_copy(
            args, dma + listener.out0_off, sizeof args);
        const uint32_t context = qcom_flis_r32(args);
        const uint32_t n = qcom_flis_r32(args + 12);
        int32_t response = FLIS_AEE_EBADPARM;
        uint32_t used = 0;
        if (n <= FLIS_IN_CAP) {
            IcelandSensorDma::iceland_sensor_dma_copy(
                shadow + FLIS_IN_OFF, dma + FLIS_IN_OFF, n);
            response = qcom_flis_dispatch(&listener, shadow, qcom_flis_r32(args + 4),
                                          qcom_flis_r32(args + 8), n, &used);
        }
        return build(Next, context, response, used);
    }
};
