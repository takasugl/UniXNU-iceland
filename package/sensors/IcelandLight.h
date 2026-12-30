// SPDX-License-Identifier: BSD-2-Clause-Patent
// OPD2513 SNS service. All methods run on the existing GLINK worker.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "QcomQrtr.h"
#include "QcomQshAls.h"
#include "IcelandAlsHid.h"

struct IcelandLight {
    static constexpr uint32_t local = 0x4410;
    static constexpr uint32_t fastAttempts = 4;
    static constexpr uint32_t mediumAttempts = 12;
    static constexpr uint32_t fastDelayMs = 1000;
    static constexpr uint32_t mediumDelayMs = 3000;
    static constexpr uint32_t slowDelayMs = 30000;
    QcomQrtr router;
    QshSuid suid;
    uint32_t node, port, attempts, samples, failures;
    uint16_t tx;
    uint64_t next;
    bool awaiting, enabled, valid, asleep;

    void clearSubscription() {
        attempts = failures = 0;
        next = 0;
        suid = {};
        awaiting = valid = enabled = false;
    }
    void disconnect() {
        if (port && !asleep) iceland_als_online(false);
        node = port = 0;
        clearSubscription();
    }
    void setAsleep(bool sleep) {
        if (asleep == sleep) return;
        asleep = sleep;
        // The link may go down before our disable can be queued. Always
        // invalidate the HID reading and discover the current SUID on wake.
        if (sleep && port && enabled) (void)submit(QSH_MSGID_CLIENT_DISABLE_REQ);
        clearSubscription();
        if (port) iceland_als_online(!sleep);
    }
    void reset(QcomQrtrSend send, void *ctx, bool up) {
        disconnect();
        qcom_qrtr_init(&router, 1, send, ctx);
        qcom_qrtr_add_service(&router, 0, 0, local, indication, this);
        qcom_qrtr_set_service_hook(&router, service, this);
        if (up) qcom_qrtr_start(&router);
    }
    static void service(void *ctx, QcomQrtr *q, uint32_t id, uint32_t, uint32_t remote,
                        uint32_t server, int added) {
        auto &s = *static_cast<IcelandLight *>(ctx);
        if (id != QSH_SNS_CLIENT_SVC_ID || !server || server == QCOM_QRTR_PORT_CTRL) return;
        if (!added) {
            if (remote == s.node && s.port == server) s.disconnect();
        } else if (q->hello_received && remote == q->remote_node && (remote != s.node || s.port != server)) {
            s.disconnect();
            s.port = server;
            s.node = remote;
            if (!s.asleep) iceland_als_online(true);
        }
    }
    bool submit(uint32_t command) {
        uint8_t pb[112], packet[160];
        const auto delivery = command == QSH_MSGID_CLIENT_DISABLE_REQ ? QSH_DELIVERY_NO_WAKEUP : QSH_DELIVERY_WAKEUP;
        const auto n = command == QSH_MSGID_SUID_REQ
            ? qsh_pb_encode_suid_lookup_ex(pb, sizeof pb, "ambient_light", 1, QSH_CLIENT_PROC_APSS, QSH_DELIVERY_WAKEUP)
            : qsh_pb_encode_client_req_ex(pb, sizeof pb, suid, command,
                                          QSH_CLIENT_PROC_APSS, delivery, nullptr, 0);
        if (!n) return false;
        size_t len = qsh_qmi_encode_sns_req(packet, sizeof packet, ++tx, pb, static_cast<uint16_t>(n));
        if (!len || len + 4 > sizeof packet) return false;
        packet[len++] = 0x10;
        packet[len++] = 1;
        packet[len++] = 0;
        packet[len++] = 1;
        qsh_wr16(packet + 5, static_cast<uint16_t>(len - 7));
        return !qcom_qrtr_send_data(&router, local, node, port, packet, static_cast<uint32_t>(len));
    }
    void tick(uint64_t ms) {
        // A service announcement can precede loading calibration. Retry an empty
        // lookup or failed subscription, but never poll a working on-change
        // subscription. Keep a slow retry so a late SSC service can recover.
        if (asleep || !port || valid || ms < next) return;
        const bool lookup = !(suid.low | suid.high);
        const uint32_t prior = attempts;
        if (attempts != UINT32_MAX) ++attempts;
        next = ms + (prior < fastAttempts ? fastDelayMs
                   : prior < mediumAttempts ? mediumDelayMs : slowDelayMs);
        if (submit(lookup ? QSH_MSGID_SUID_REQ : QSH_MSGID_STD_ON_CHANGE_CFG)) {
            awaiting = lookup;
            enabled = !lookup;
        }
    }

    // A response may contain multiple events. The shared decoder flattens
    // these into a single array and a single accuracy. Decode each field 2
    // separately so that the lux value and its accuracy stay paired. Publish
    // only after the whole message has been validated, including its source.
    struct Report {
        QshSuid source, sensor;
        uint32_t mlux;
        bool error, measured;
    };
    static bool parse(const uint8_t *pb, size_t n, Report &out) {
        qshpb_reader r;
        qshpb_reader_init(&r, pb, n);
        bool haveSource = false;
        while (qshpb_remaining(&r)) {
            const auto start = r.pos;
            uint32_t field = 0, wire = 0;
            if (qshpb_next_field(&r, &field, &wire) != QSHPB_OK) return false;
            if (field == 1) {
                qshpb_reader id;
                if (haveSource || qshpb_get_submsg(&r, wire, &id) != QSHPB_OK ||
                    qsh_pb_parse_suid_msg(&id, &out.source)) return false;
                haveSource = true;
                continue;
            }
            if (qshpb_skip(&r, wire) != QSHPB_OK) return false;
            if (field != 2) continue;
            QshEventParsed e;
            if (wire != QSHPB_WT_LEN || qsh_pb_parse_client_event(pb + start, r.pos - start, &e)) return false;
            if (e.error_code) out.error = true;
            if (e.has_suid_resp && !memcmp(e.suid_data_type, "ambient_light", sizeof("ambient_light")) &&
                (e.found_suid.low | e.found_suid.high)) out.sensor = e.found_suid;
            if (!e.has_sensor_data || !e.data_count || !e.accuracy || e.accuracy > 3) continue;
            // The first intensity channel is lux. Reject outliers rather than
            // letting the shared converter clamp them to maximum brightness.
            const uint32_t bits = e.data_bits[0];
            uint32_t mlux = 0;
            if (bits > 0x47c35000u || !qsh_f32_bits_to_millilux(bits, &mlux)) continue;
            out.mlux = mlux;
            out.measured = true;
        }
        return haveSource;
    }
    static void indication(void *ctx, QcomQrtr *, uint32_t, uint32_t remote,
                           uint32_t server, const uint8_t *data, uint32_t size) {
        auto &s = *static_cast<IcelandLight *>(ctx);
        if (s.asleep || (!s.awaiting && !s.enabled) || !s.port ||
            server != s.port || remote != s.node || size < 7 ||
            qsh_rd16(data + 5) != size - 7) return;
        bool found = false;
        for (uint32_t i = 7; i < size;) {
            if (size - i < 3) return;
            const auto tag = data[i];
            const auto len = qsh_rd16(data + i + 1);
            i += 3;
            if (len > size - i) return;
            if (tag == 2) {
                if (found || len < 2 || qsh_rd16(data + i) != len - 2) return;
                found = true;
            }
            i += len;
        }
        if (!found) return;
        const uint8_t *pb = nullptr;
        size_t n = 0;
        Report e{};
        if (qsh_qmi_extract_ind_pb(data, size, nullptr, &pb, &n) || !parse(pb, n, e)) return;
        if (s.awaiting && !e.error &&
            e.source.low == QSH_SUID_LOOKUP_LOW && e.source.high == QSH_SUID_LOOKUP_HIGH &&
            (e.sensor.low | e.sensor.high) && !qsh_suid_eq(e.sensor, e.source)) {
            s.suid = e.sensor;
            s.awaiting = false;
            s.attempts = 0;
            s.next = 0;
            return;
        }
        if (!s.enabled || !qsh_suid_eq(e.source, s.suid)) return;
        if (e.error) {
            s.disconnectSample();
            return;
        }
        if (!e.measured) return;
        s.valid = true;
        s.failures = 0;
        ++s.samples;
        iceland_als_sample(e.mlux);
    }
    void disconnectSample() {
        iceland_als_online(true);
        awaiting = valid = enabled = false;
        if (failures != UINT32_MAX) ++failures;
        attempts = 0;
        suid = {};
    }
};
