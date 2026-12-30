// SPDX-License-Identifier: BSD-2-Clause-Patent
// Synthetic SSC peer. Exercise the actual QRTR router and QSH decoders.
#include "../IcelandLight.h"
#include <cassert>
#include <vector>

using Bytes = std::vector<uint8_t>;
constexpr uint32_t remote = 7, server = 100, ctrl = QCOM_QRTR_PORT_CTRL;
constexpr QshSuid lookup = {QSH_SUID_LOOKUP_LOW, QSH_SUID_LOOKUP_HIGH};
constexpr QshSuid light = {101, 202}, other = {303, 404};
static IcelandAls::Mailbox hid;
static std::vector<uint32_t> readings;

extern "C" void iceland_als_online(bool up) { hid.reset(up); }
extern "C" void iceland_als_sample(uint32_t mlux) {
    assert(hid.sample(mlux));
    readings.push_back(mlux);
}

// Encode little-endian fields independently of the implementation under test.
static void put(Bytes &b, uint64_t x, unsigned n = 4) {
    while (n--) {
        b.push_back(static_cast<uint8_t>(x));
        x >>= 8;
    }
}

static void field(Bytes &b, uint8_t tag, const Bytes &contents) {
    assert(contents.size() < 128); // all fixture lengths fit in one varint
    b.push_back(tag);
    b.push_back(static_cast<uint8_t>(contents.size()));
    b.insert(b.end(), contents.begin(), contents.end());
}

static Bytes uid(QshSuid id) {
    Bytes p{9};
    put(p, id.low, 8);
    p.push_back(17);
    put(p, id.high, 8);
    return p;
}

static Bytes event(QshSuid src, uint32_t msg, const Bytes &payload) {
    Bytes data, e{13};
    field(data, 10, uid(src));
    put(e, msg);
    e.push_back(17);
    put(e, 19200000, 8);
    field(e, 26, payload);
    field(data, 18, e);
    return data;
}

static Bytes discovery(const char *name = "ambient_light", QshSuid id = light,
                       QshSuid src = lookup) {
    Bytes payload;
    field(payload, 10, Bytes(name, name + strlen(name)));
    field(payload, 18, uid(id));
    return event(src, QSH_MSGID_SUID_EVENT, payload);
}

static Bytes sample(uint32_t bits, int accuracy = 3, bool packed = false, QshSuid src = light) {
    Bytes data;
    if (packed) {
        Bytes values;
        put(values, bits);
        put(values, 0x42c80000); // raw channel, never report as lux
        field(data, 10, values);
    } else {
        data.push_back(13);
        put(data, bits);
    }
    if (accuracy >= 0) {
        data.push_back(16);
        data.push_back(static_cast<uint8_t>(accuracy));
    }
    return event(src, QSH_MSGID_STD_SENSOR_EVENT, data);
}

// One shared SUID followed by several independent response bodies.
static Bytes batch(std::initializer_list<Bytes> reports) {
    Bytes prefix;
    field(prefix, 10, uid(light));
    Bytes combined = prefix;
    for (const auto &p : reports) {
        assert(p.size() > prefix.size() && !memcmp(prefix.data(), p.data(), prefix.size()));
        combined.insert(combined.end(), p.begin() + prefix.size(), p.end());
    }
    return combined;
}

static Bytes indication(const Bytes &pb, uint16_t msg = QSH_SNS_CLIENT_REPORT_IND) {
    Bytes b{QCOM_QMI_INDICATION, 0, 0};
    put(b, msg, 2);
    put(b, pb.size() + 16, 2);
    put(b, 1, 1);
    put(b, 8, 2);
    put(b, 42, 8);
    put(b, 2, 1);
    put(b, pb.size() + 2, 2);
    put(b, pb.size(), 2);
    b.insert(b.end(), pb.begin(), pb.end());
    return b;
}

static Bytes frame(uint32_t kind, const Bytes &body, uint32_t src = server,
                   uint32_t node = remote, uint32_t port = IcelandLight::local) {
    Bytes b;
    for (uint32_t x : {1u, kind, node, src, 0u, uint32_t(body.size()), 1u, port}) put(b, x);
    b.insert(b.end(), body.begin(), body.end());
    while (b.size() % 4) b.push_back(0);
    return b;
}

struct Peer {
    IcelandLight device{};
    std::vector<Bytes> sent;
    bool refuse = false;

    static int capture(void *ctx, const uint8_t *packet, uint32_t n) {
        Peer &p = *static_cast<Peer *>(ctx);
        if (p.refuse) return -1;
        p.sent.emplace_back(packet, packet + n);
        return 0;
    }
    void receive(const Bytes &packet) {
        assert(!qcom_qrtr_receive(&device.router, packet.data(), uint32_t(packet.size())));
    }
    void control(uint32_t kind, uint32_t port = server, uint32_t svc = QSH_SNS_CLIENT_SVC_ID) {
        Bytes b;
        put(b, kind);
        if (kind == QCOM_QRTR_NEW_SERVER || kind == QCOM_QRTR_DEL_SERVER) {
            for (uint32_t x : {svc, 1u, remote, port}) put(b, x);
        } else b.resize(20);
        receive(frame(kind, b, ctrl, remote, ctrl));
    }
    void report(const Bytes &pb, uint32_t src = server) {
        receive(frame(QCOM_QRTR_DATA, indication(pb), src));
    }
    Peer() {
        readings.clear();
        device.reset(capture, this, true);
        assert(sent.size() == 1 && qsh_rd32(sent.front().data() + 4) == QCOM_QRTR_HELLO);
        control(QCOM_QRTR_HELLO);
        control(QCOM_QRTR_NEW_SERVER, server + 10, 17);
        device.tick(0);
        assert(!hid.read().online() && sent.size() == 1);
        control(QCOM_QRTR_NEW_SERVER);
        assert(hid.read().online() && !hid.read().valid());
    }
    ~Peer() {
        device.reset(capture, this, false);
        assert(!hid.read().online());
    }
    void request(uint64_t time, QshSuid id, uint32_t msg, uint32_t port = server) {
        const auto count = sent.size();
        device.tick(time);
        assert(sent.size() == count + 1);
        checkRequest(id, msg, port);
    }
    void checkRequest(QshSuid id, uint32_t msg, uint32_t port = server) const {
        const auto &pkt = sent.back();
        auto p = pkt.data();
        assert(pkt.size() >= 39 && qsh_rd32(p) == 1 && qsh_rd32(p + 4) == QCOM_QRTR_DATA);
        assert(qsh_rd32(p + 8) == 1 && qsh_rd32(p + 12) == IcelandLight::local);
        assert(qsh_rd32(p + 24) == remote && qsh_rd32(p + 28) == port);
        const uint32_t len = qsh_rd32(p + 20);
        assert(pkt.size() == 32 + ((len + 3) & ~3u));
        QcomQmiMessage qmi{};
        assert(!qcom_qmi_parse(p + 32, len, &qmi));
        assert(qmi.message == QSH_SNS_CLIENT_REQ_MSG && qmi.type == QCOM_QMI_REQUEST);
        assert(qmi.length + 7u == len && qmi.transaction != 0);
        uint32_t size = 0;
        const auto *jumbo = qcom_qmi_tlv(&qmi, 16, &size);
        assert(jumbo && size == 1 && *jumbo == 1);
        const auto *pb = qcom_qmi_tlv(&qmi, 1, &size);
        assert(pb && size >= 2 && qsh_rd16(pb) + 2u == size);
        Bytes expected, body;
        field(expected, 10, uid(id));
        expected.push_back(21);
        put(expected, msg);
        const uint8_t noWake = msg == QSH_MSGID_CLIENT_DISABLE_REQ;
        field(expected, 26, {8, 1, 16, noWake}); // APSS, no wakeup on disable
        if (msg == QSH_MSGID_SUID_REQ) {
            const char name[] = "ambient_light";
            Bytes filter;
            field(filter, 10, Bytes(name, name + sizeof(name) - 1));
            filter.insert(filter.end(), {16, 0, 24, 1}); // default sensor only
            field(body, 18, filter);
        }
        field(expected, 34, body);
        assert(Bytes(pb + 2, pb + size) == expected);
    }
    void quiet(uint64_t time) {
        const auto count = sent.size();
        device.tick(time);
        assert(sent.size() == count);
    }
    void subscribe(uint64_t time = 0, uint32_t port = server) {
        request(time, lookup, QSH_MSGID_SUID_REQ, port);
        report(discovery(), port);
        request(time + 1, light, QSH_MSGID_STD_ON_CHANGE_CFG, port);
    }
};

static void valid_readings() {
    Peer p;
    p.request(0, lookup, QSH_MSGID_SUID_REQ);
    p.report(discovery("proximity"));
    p.report(discovery("ambient_light", {}));
    p.report(discovery("ambient_light", lookup));
    p.report(discovery("ambient_light", light, other));
    p.report(discovery(), server + 1);
    p.quiet(999);
    p.request(1000, lookup, QSH_MSGID_SUID_REQ);
    p.report(discovery());
    p.report(sample(0x439c0000)); // no subscription yet
    assert(readings.empty());
    p.request(1001, light, QSH_MSGID_STD_ON_CHANGE_CFG);
    p.report(sample(0x439c0000, 1)); // 312 lux
    assert(hid.read().valid() && hid.read().lux() == 312);
    p.report(sample(0x3fc00000, 2, true)); // packed 1.5 lux + raw
    p.report(sample(0));
    p.receive(frame(QCOM_QRTR_DATA, indication(sample(0x47c35000), QSH_SNS_CLIENT_JUMBO_IND)));
    assert((readings == std::vector<uint32_t>{312000, 1500, 0, 100000000}));
    p.quiet(120000);
}

static void batch_reports() {
    Peer p;
    p.subscribe();
    const auto invalid = sample(0x47c35000, 0);
    const auto one = sample(0x3f800000, 1);
    const auto ten = sample(0x41200000, 2, true);
    p.report(batch({invalid, one}));
    p.report(batch({one, ten, invalid, sample(0x7f800000, 3)}));
    p.report(batch({invalid, event(light, 99, {}), sample(0, 0)}));
    assert((readings == std::vector<uint32_t>{1000, 10000}));
    auto bad = batch({one, ten});
    bad.pop_back(); // no partial publication on a truncated later event
    p.report(bad);
    bad = batch({one});
    field(bad, 10, uid(light)); // repeated source field
    p.report(bad);
    assert(hid.read().valid() && hid.read().lux() == 10 && readings.size() == 2);
    p.report(batch({ten, event(light, 129, {8, 1}), one}));
    assert(!hid.read().valid() && readings.size() == 2);
}

static void bad_reports() {
    Peer p;
    p.subscribe();
    const auto good = sample(0x439c0000);
    p.report(sample(0x439c0000, 3, false, other));
    p.report(good, server + 1);
    p.receive(frame(QCOM_QRTR_DATA, indication(good), server, remote + 1));
    p.receive(frame(QCOM_QRTR_DATA, indication(good), server, remote, IcelandLight::local + 1));
    for (uint32_t bits : {0xbf800000u, 0x47c35001u, 0x7f800000u, 0x7fc00000u, 0xff800000u})
        p.report(sample(bits));
    assert(readings.empty());
    for (int accuracy : {-1, 0, 4}) p.report(sample(0x439c0000, accuracy));
    assert(readings.empty());
    p.report(event(light, QSH_MSGID_STD_SENSOR_EVENT, {10, 0, 16, 3}));
    p.report(event(light, QSH_MSGID_STD_SENSOR_EVENT, {10, 1, 17, 16, 3}));
    p.report(event(light, 99, {13, 0, 0, 0, 0, 16, 3}));
    for (size_t i = 0; i < good.size(); ++i) p.report(Bytes(good.begin(), good.begin() + i));
    const auto qmi = indication(good);
    for (size_t i = 0; i < qmi.size(); ++i)
        p.receive(frame(QCOM_QRTR_DATA, Bytes(qmi.begin(), qmi.begin() + i)));
    const auto packet = frame(QCOM_QRTR_DATA, qmi);
    for (uint32_t i = 0; i < 32 + qmi.size(); ++i)
        assert(qcom_qrtr_receive(&p.device.router, packet.data(), i) < 0);
    assert(readings.empty());
    for (size_t offset : {0u, 3u, 5u, 19u, 21u}) {
        auto bad = qmi;
        bad[offset] += offset == 3 ? 2 : 1; // 0x22 is a valid jumbo report
        p.receive(frame(QCOM_QRTR_DATA, bad));
    }
    assert(readings.empty());
    for (unsigned extra : {1u, 2u}) {
        auto bad = qmi;
        bad.resize(bad.size() + extra);
        bad[5] += extra; // QMI size correct but trailing TLV incomplete
        p.receive(frame(QCOM_QRTR_DATA, bad));
        bad[19] += extra; // TLV contains more bytes than the payload length
        p.receive(frame(QCOM_QRTR_DATA, bad));
    }
    auto duplicate = qmi;
    duplicate.insert(duplicate.end(), qmi.begin() + 18, qmi.end());
    duplicate[5] = static_cast<uint8_t>(duplicate.size() - 7);
    p.receive(frame(QCOM_QRTR_DATA, duplicate));
    assert(!hid.read().valid() && readings.empty());
    p.report(good);
    assert(readings.size() == 1 && readings.front() == 312000);
}

static void reconnect() {
    Peer p;
    p.subscribe();
    p.report(sample(0x3f800000));
    const auto old = hid.read();
    p.control(QCOM_QRTR_NEW_SERVER);
    p.quiet(4000);
    assert(old.valid() && hid.read().bits == old.bits);
    p.report(event(light, 129, {8, 1}));
    assert(!hid.read().valid());
    p.report(sample(0));
    assert(readings.size() == 1);
    p.subscribe(10000);
    p.report(sample(0));
    assert(hid.read().valid() && readings.size() == 2);
    p.control(QCOM_QRTR_DEL_SERVER);
    p.report(sample(0));
    assert(!hid.read().online() && readings.size() == 2);
    p.quiet(50000);
    p.control(QCOM_QRTR_NEW_SERVER, server + 1);
    p.subscribe(50001, server + 1);
    p.report(sample(0x3f800000)); // stale port
    assert(!hid.read().valid());
    p.report(sample(0x3f800000), server + 1);
    assert(hid.read().valid() && readings.size() == 3);
    p.control(QCOM_QRTR_BYE);
    assert(!hid.read().online());
    p.quiet(60000);
    p.control(QCOM_QRTR_HELLO);
    p.control(QCOM_QRTR_NEW_SERVER);
    p.subscribe(60001);
    p.report(sample(0));
    assert(hid.read().valid() && readings.size() == 4);
}

static void timeout(bool subscribe) {
    Peer p;
    if (subscribe) {
        p.request(0, lookup, QSH_MSGID_SUID_REQ);
        p.report(discovery());
    }
    uint64_t now = 0;
    for (unsigned i = 0; i < 28; ++i) {
        if (subscribe) p.request(now, light, QSH_MSGID_STD_ON_CHANGE_CFG);
        else p.request(now, lookup, QSH_MSGID_SUID_REQ);
        now += i < IcelandLight::fastAttempts ? IcelandLight::fastDelayMs
             : i < IcelandLight::mediumAttempts ? IcelandLight::mediumDelayMs
             : IcelandLight::slowDelayMs;
    }
    // The old implementation stopped permanently after its retry budget.
    // Late SSC readiness must recover, with the retry rate capped at 30 seconds.
    p.quiet(now - 1);
    if (subscribe) p.request(now, light, QSH_MSGID_STD_ON_CHANGE_CFG);
    else p.request(now, lookup, QSH_MSGID_SUID_REQ);
    now += IcelandLight::slowDelayMs;
    p.quiet(now - 1);
    if (subscribe) p.request(now, light, QSH_MSGID_STD_ON_CHANGE_CFG);
    else p.request(now, lookup, QSH_MSGID_SUID_REQ);
    assert(!hid.read().valid() && readings.empty());
    p.control(QCOM_QRTR_DEL_SERVER);
    p.control(QCOM_QRTR_NEW_SERVER);
    p.subscribe(now + 1);
    p.report(sample(0));
    assert(hid.read().valid() && readings.size() == 1);
}

static void tx_refused() {
    Peer p;
    p.report(discovery()); // unsolicited announcement before any lookup
    p.refuse = true;
    p.quiet(0);
    p.report(discovery()); // a lookup that was never queued is not outstanding
    p.refuse = false;
    p.request(1000, lookup, QSH_MSGID_SUID_REQ);
    p.report(discovery());
    p.refuse = true;
    p.quiet(1001);
    p.report(sample(0));
    assert(readings.empty() && p.device.router.tx_refused == 2);
    p.refuse = false;
    p.quiet(2000);
    p.request(2001, light, QSH_MSGID_STD_ON_CHANGE_CFG);
    p.report(sample(0));
    assert(readings.size() == 1);
}

static void sleep_wake() {
    Peer p;
    p.subscribe();
    p.report(sample(0x439c0000));
    auto count = p.sent.size();
    p.device.setAsleep(true);
    p.device.setAsleep(true);
    assert(p.sent.size() == count + 1 && !hid.read().online());
    p.checkRequest(light, QSH_MSGID_CLIENT_DISABLE_REQ);
    p.report(sample(0));
    p.report(discovery());
    p.quiet(60000);
    p.device.setAsleep(false);
    assert(hid.read().online() && !hid.read().valid());
    p.report(discovery());
    p.report(sample(0));
    p.request(60001, lookup, QSH_MSGID_SUID_REQ);
    p.report(sample(0));
    p.report(discovery("ambient_light", other));
    p.report(sample(0, 3, false, other)); // cannot publish before the on-change request
    p.request(60002, other, QSH_MSGID_STD_ON_CHANGE_CFG);
    p.report(sample(0)); // prior SUID
    assert(!hid.read().valid() && readings.size() == 1);
    p.report(sample(0x3f800000, 3, true, other));
    p.device.setAsleep(false); // repeated notification must not invalidate the sample
    assert(hid.read().valid() && hid.read().lux() == 1 && readings.size() == 2);
    p.refuse = true;
    p.device.setAsleep(true);
    assert(!hid.read().online() && p.device.router.tx_refused == 1);
    p.refuse = false;
    p.control(QCOM_QRTR_DEL_SERVER);
    p.control(QCOM_QRTR_NEW_SERVER, server + 1);
    assert(!hid.read().online());
    p.quiet(70000);
    p.device.setAsleep(false);
    p.subscribe(70001, server + 1);
    p.report(sample(0), server + 1);
    assert(hid.read().valid() && hid.read().lux() == 0 && readings.size() == 3);
}

static void sleep_during_lookup() {
    Peer p;
    p.request(0, lookup, QSH_MSGID_SUID_REQ);
    const auto count = p.sent.size();
    p.device.setAsleep(true);
    assert(p.sent.size() == count); // no subscribed sensor to disable
    p.device.reset(Peer::capture, &p, false);
    p.device.reset(Peer::capture, &p, true);
    p.control(QCOM_QRTR_HELLO);
    p.control(QCOM_QRTR_NEW_SERVER);
    p.report(discovery());
    p.quiet(10000);
    assert(!hid.read().online());
    p.device.setAsleep(false);
    p.subscribe(10001);
    p.report(sample(0));
    assert(hid.read().valid() && readings.size() == 1);
}

static void recurring_error() {
    Peer p;
    for (unsigned i = 0; i < 6; ++i) {
        p.subscribe(i * 5000);
        p.report(event(light, i % 2 ? 129 : 770, {8, 1}));
        p.report(sample(0x3f800000));
        assert(!hid.read().valid() && readings.empty());
    }
    // Errors no longer disable the client permanently.
    p.request(26001, lookup, QSH_MSGID_SUID_REQ);
    p.control(QCOM_QRTR_DEL_SERVER);
    p.control(QCOM_QRTR_NEW_SERVER);
    p.subscribe(30001);
    p.report(sample(0x3f800000));
    assert(readings.size() == 1 && readings.front() == 1000);
}

int main() {
    valid_readings();
    batch_reports();
    bad_reports();
    reconnect();
    timeout(false);
    timeout(true);
    tx_refused();
    sleep_wake();
    sleep_during_lookup();
    recurring_error();
}
