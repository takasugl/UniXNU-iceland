// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only sensor DMA reservation and FastRPC session state-machine checks.
#include "IcelandRpc.h"
#include "IcelandSscSleep.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {
unsigned checks;

#define CHECK(expr) do { \
    ++checks; \
    if (!(expr)) { \
        std::fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); \
        std::abort(); \
    } \
} while (0)

constexpr unsigned smmuBytes = 0x100000u;
constexpr unsigned smmuWords = smmuBytes / sizeof(uint32_t);
constexpr unsigned smmuCount = 81u;
constexpr unsigned smmuPages = 64u;
constexpr unsigned smmuBank = smmuCount - 1u;
constexpr unsigned smmuCb = (smmuPages + smmuBank) * 4096u;
constexpr uint16_t audioIds[] = {0x1001, 0x1081, 0x1041, 0x1061};

struct FakeSmmu {
    std::vector<uint32_t> words;
    unsigned writes;

    FakeSmmu(unsigned slots, unsigned audio, bool bankReady)
        : words(smmuWords, 0), writes(0) {
        words[0x20 / 4] = (1u << 30) | slots;
        // 64 page records, 81 context banks, and three 48-bit address widths.
        words[0x24 / 4] = smmuCount | (5u << 28);
        words[0x28 / 4] = (1u << 12) | (5u << 0) | (5u << 4) | (5u << 8);
        if (bankReady) {
            words[smmuCb / 4] = 0;
            words[(0x1000 + 4 * smmuBank) / 4] = 0x10000u;
            words[(0x1800 + 4 * smmuBank) / 4] = 1u;
        }
        for (unsigned i = 0; i < audio; ++i) setStream(i, audioIds[i], 0u, smmuBank);
    }

    static uint32_t read(void *opaque, unsigned offset) {
        auto *self = static_cast<FakeSmmu *>(opaque);
        CHECK(!(offset & 3u) && offset <= smmuBytes - 4u);
        return self->words[offset / 4];
    }

    static void write(void *opaque, unsigned offset, uint32_t value) {
        auto *self = static_cast<FakeSmmu *>(opaque);
        CHECK(!(offset & 3u) && offset <= smmuBytes - 4u);
        ++self->writes;
        self->words[offset / 4] = value;
    }

    smmu_io io() { return {this, read, write}; }

    void setStream(unsigned slot, uint16_t stream, uint16_t mask, uint32_t bank) {
        CHECK(slot < 128u);
        words[(0x800 + 4 * slot) / 4] =
            0x80000000u | (uint32_t(mask) << 16) | uint32_t(stream);
        words[(0xc00 + 4 * slot) / 4] = bank;
    }

    uint32_t smr(unsigned slot) const {
        CHECK(slot < 128u);
        return words[(0x800 + 4 * slot) / 4];
    }

    uint32_t s2cr(unsigned slot) const {
        CHECK(slot < 128u);
        return words[(0xc00 + 4 * slot) / 4];
    }
};

void dma_reservation() {
    using namespace IcelandSensorDma;
    static_assert(base == 0xac020000ull && size == 0x40000u);
    static_assert(base + size == 0xac060000ull);
    static_assert(base >= 0xac000000ull && base + size <= 0xac100000ull);
    static_assert(ids[0] == 0x1003 && ids[1] == 0x1043);
    static_assert(masks[0] == 0x80 && masks[1] == 0x20);
}

void sleep_transitions() {
    IcelandSscSleep gate;
    bool asleep = true;
    CHECK(!gate.transition(asleep));
    gate.set(true);
    gate.set(true);
    CHECK(gate.transition(asleep) && asleep);
    CHECK(!gate.transition(asleep));
    gate.set(false);
    gate.set(false);
    CHECK(gate.transition(asleep) && !asleep);
    // The power thread can finish sleep and wake before the GLINK tick. The
    // generation still changes, forcing the worker to invalidate the old
    // subscription before announcing the resumed sensor session.
    gate.set(true);
    gate.set(false);
    CHECK(gate.transition(asleep) && !asleep);
    CHECK(!gate.transition(asleep));
}

void smmu_routes() {
    FakeSmmu all(8, 4, true);
    auto io = all.io();
    all.writes = 0;
    CHECK(IcelandSensorDma::route(io));
    CHECK(all.writes > 0);
    for (unsigned i = 0; i < 2; ++i) {
        const unsigned slot = 4 + i;
        CHECK(all.smr(slot) ==
              (0x80000000u | (uint32_t(IcelandSensorDma::masks[i]) << 16) |
               IcelandSensorDma::ids[i]));
        CHECK(all.s2cr(slot) == smmuBank);
    }
    const unsigned settled = all.writes;
    CHECK(IcelandSensorDma::route(io));
    CHECK(all.writes == settled); // exact reuse is read-only

    FakeSmmu missing(8, 3, true);
    auto missingIo = missing.io();
    missing.writes = 0;
    CHECK(!IcelandSensorDma::route(missingIo));
    CHECK(missing.writes == 0 && missing.smr(3) == 0);

    FakeSmmu wrongBank(8, 4, false);
    auto wrongBankIo = wrongBank.io();
    wrongBank.writes = 0;
    CHECK(!IcelandSensorDma::route(wrongBankIo));
    CHECK(wrongBank.writes == 0);

    // Only one free slot remains. The first sensor mapping is installed and
    // then removed when the second sensor conflicts with it.
    FakeSmmu rollback(6, 4, true);
    rollback.setStream(4, 0x2040, 0, 4);
    auto rollbackIo = rollback.io();
    rollback.writes = 0;
    CHECK(rollback.smr(5) == 0 && rollback.s2cr(5) == 0);
    CHECK(!IcelandSensorDma::route(rollbackIo));
    CHECK(rollback.writes != 0);
    CHECK(rollback.smr(5) == 0 && rollback.s2cr(5) == 0);
}

void build_limits() {
    std::vector<uint8_t> shadow(IcelandSensorDma::size);
    IcelandRpc rpc{};
    CHECK(!rpc.build(IcelandRpc::Attach));
    rpc.shadow = shadow.data();
    CHECK(!rpc.build(IcelandRpc::Next, 7u, 0, FLIS_PREV_CAP + 1u));
    CHECK(rpc.stage == IcelandRpc::Idle && rpc.payload == 0);
    CHECK(rpc.build(IcelandRpc::Next, 7u, 0, FLIS_PREV_CAP));
    CHECK(rpc.stage == IcelandRpc::Next && rpc.payload == FLIS_PREV_CAP);
    CHECK(rpc.msg.sc == QCOM_FASTRPC_SCALARS(4u, 2u, 2u));
    CHECK((rpc.msg.addr >> 56) == QCOM_FASTRPC_SID_INDEX);
    CHECK(rpc.build(IcelandRpc::Next, 7u, 0, 0));
    CHECK(rpc.stage == IcelandRpc::Next && rpc.payload == 0);
}

void normal_session() {
    std::vector<uint8_t> shadow(IcelandSensorDma::size, 0);
    std::vector<uint8_t> dma(IcelandSensorDma::size, 0);
    IcelandRpc rpc{};
    rpc.shadow = shadow.data();

    CHECK(!rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Stopped);

    CHECK(rpc.build(IcelandRpc::Attach));
    CHECK(rpc.stage == IcelandRpc::Attach && rpc.msg.handle == 1u);
    CHECK((rpc.msg.sc >> 24) == 0u);
    CHECK(rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Open && rpc.msg.handle == 0u);
    CHECK(rpc.output != 0u && rpc.output + 8u <= IcelandSensorDma::size);
    qcom_flis_w32(dma.data() + rpc.output, 0x1234u);
    qcom_flis_w32(dma.data() + rpc.output + 4u, 0u);
    CHECK(rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Register && rpc.handle == 0x1234u);
    CHECK(rpc.msg.handle == 0x1234u && (rpc.msg.sc >> 24) == 0u);
    CHECK(rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Init && rpc.msg.handle == 3u);
    CHECK((rpc.msg.sc >> 24) == 3u);
    CHECK(rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Next);
    CHECK((rpc.msg.addr >> 56) == QCOM_FASTRPC_SID_INDEX);
    CHECK(rpc.msg.sc == QCOM_FASTRPC_SCALARS(4u, 2u, 2u));

    const unsigned input = rpc.listener.out0_off;
    CHECK(input && input + 16u <= QCOM_FASTRPC_PAGE_SIZE);
    qcom_flis_w32(dma.data() + input, 0x55667788u);
    qcom_flis_w32(dma.data() + input + 4u, 0u);
    qcom_flis_w32(dma.data() + input + 8u, 0u);
    qcom_flis_w32(dma.data() + input + 12u, FLIS_IN_CAP + 1u);
    const uint8_t canary = 0xa5u;
    std::memset(shadow.data() + FLIS_IN_OFF, canary, 32u);
    const unsigned calls = rpc.listener.calls;
    CHECK(rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Next && rpc.payload == 0);
    CHECK(rpc.listener.calls == calls);
    for (unsigned i = 0; i < 32u; ++i)
        CHECK(shadow[FLIS_IN_OFF + i] == canary);
    CHECK((rpc.msg.addr >> 56) == QCOM_FASTRPC_SID_INDEX);
    const auto *rpra = reinterpret_cast<const QcomFastrpcRemoteBuf *>(shadow.data());
    CHECK(rpra[0].pv + 16u <= QCOM_FASTRPC_PAGE_SIZE);
    const unsigned prev = static_cast<unsigned>(rpra[0].pv);
    CHECK(qcom_flis_r32(shadow.data() + prev) == 0x55667788u);
    CHECK(qcom_flis_r32(shadow.data() + prev + 4u) == uint32_t(FLIS_AEE_EBADPARM));
    CHECK(qcom_flis_r32(shadow.data() + prev + 8u) == 0u);

    // An exact-capacity input reaches the dispatcher and reports its own error.
    const unsigned next = rpc.listener.out0_off;
    qcom_flis_w32(dma.data() + next, 0x66778899u);
    qcom_flis_w32(dma.data() + next + 4u, 0u);
    qcom_flis_w32(dma.data() + next + 8u, 0u);
    qcom_flis_w32(dma.data() + next + 12u, FLIS_IN_CAP);
    std::memset(shadow.data() + FLIS_IN_OFF, 0, FLIS_IN_CAP);
    CHECK(rpc.reply(0, dma.data()));
    CHECK(rpc.stage == IcelandRpc::Next && rpc.listener.calls == calls + 1u);
    rpra = reinterpret_cast<const QcomFastrpcRemoteBuf *>(shadow.data());
    CHECK(rpra[0].pv + 16u <= QCOM_FASTRPC_PAGE_SIZE);
    const unsigned exact = static_cast<unsigned>(rpra[0].pv);
    CHECK(qcom_flis_r32(shadow.data() + exact) == 0x66778899u);
    CHECK(qcom_flis_r32(shadow.data() + exact + 4u) == uint32_t(FLIS_AEE_EUNSUP));
    CHECK(qcom_flis_r32(shadow.data() + exact + 8u) == 0u);
}

void failures() {
    std::vector<uint8_t> shadow(IcelandSensorDma::size, 0);
    std::vector<uint8_t> dma(IcelandSensorDma::size, 0);

    IcelandRpc attach{};
    attach.shadow = shadow.data();
    CHECK(attach.build(IcelandRpc::Attach));
    CHECK(!attach.reply(-1, dma.data()));
    CHECK(attach.stage == IcelandRpc::Stopped);

    IcelandRpc open{};
    open.shadow = shadow.data();
    CHECK(open.build(IcelandRpc::Attach));
    CHECK(open.reply(0, dma.data()) && open.stage == IcelandRpc::Open);
    qcom_flis_w32(dma.data() + open.output, 7u);
    qcom_flis_w32(dma.data() + open.output + 4u, 1u);
    CHECK(open.reply(0, dma.data()));
    CHECK(open.stage == IcelandRpc::Release);
    CHECK(!open.reply(0, dma.data()) && open.stage == IcelandRpc::Stopped);

    IcelandRpc release{};
    release.shadow = shadow.data();
    CHECK(release.build(IcelandRpc::Attach));
    CHECK(release.reply(0, dma.data()));
    qcom_flis_w32(dma.data() + release.output, 7u);
    qcom_flis_w32(dma.data() + release.output + 4u, 0u);
    CHECK(release.reply(0, dma.data()) && release.stage == IcelandRpc::Register);
    const std::vector<uint8_t> before(shadow.begin(),
                                      shadow.begin() + QCOM_FASTRPC_PAGE_SIZE);
    CHECK(release.reply(-7, dma.data()));
    CHECK(release.stage == IcelandRpc::Release && release.payload == 0);
    CHECK(std::equal(before.begin(), before.end(), shadow.begin()));
    CHECK((release.msg.addr >> 56) == QCOM_FASTRPC_SID_INDEX);
    CHECK((release.msg.addr & 0xffffffffull) ==
          ((IcelandRpc::base + IcelandRpc::releaseOff) & 0xffffffffull));
}

} // namespace

int main() {
    dma_reservation();
    sleep_transitions();
    smmu_routes();
    build_limits();
    normal_session();
    failures();
    std::printf("sensor session checks passed (%u)\n", checks);
    return 0;
}
