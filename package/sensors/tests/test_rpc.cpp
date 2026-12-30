/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Entirely synthetic FastRPC requests. No hardware or private registry needed. */
#include "IcelandVfs.h"
#include "QcomFastrpcProto.h"
#include "QcomFastrpcListener.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

namespace {
unsigned checks;
#define CHECK(x) do { ++checks; if (!(x)) { \
    std::fprintf(stderr, "line %d failed: %s\n", __LINE__, #x); std::abort(); \
} } while (0)

constexpr uint64_t pa = 0x84000000ull;
constexpr uint64_t bus = 0x0300000084000000ull;
constexpr int32_t client = 103;
constexpr unsigned sns = QCOM_FASTRPC_PD_SENSORS;
constexpr auto bad = FLIS_AEE_EBADPARM;
constexpr auto fileError = FLIS_AEE_EFILE;
constexpr auto unsupported = FLIS_AEE_EUNSUP;
alignas(4096) uint8_t heap[FLIS_HEAP_MIN_BYTES];
alignas(4096) uint8_t page[QCOM_FASTRPC_PAGE_SIZE];
ShengSensorsVfs vfs;
QcomFastrpcListener listener;
unsigned live;
bool failAllocation;
uint32_t replyLength;

void *allocate(void *, size_t bytes)
{
    if (failAllocation) return nullptr;
    void *p = std::malloc(bytes);
    CHECK(p && bytes && bytes <= ICELAND_SNS_READ_CAP);
    ++live;
    return p;
}
void release(void *, void *p)
{
    CHECK(p && live);
    --live;
    std::free(p);
}
int readFile(void *, const char *path, uint8_t **data, uint32_t *size)
{
    return sheng_sns_vfs_read(&vfs, path, data, size);
}
int writeFile(void *, const char *path, uint32_t pos, const uint8_t *data, uint32_t size)
{
    return sheng_sns_vfs_write_at(&vfs, path, pos, data, size);
}
int statFile(void *, const char *path, int *dir, uint64_t *size)
{
    return sheng_sns_vfs_stat(&vfs, path, dir, size);
}
int listDir(void *, const char *path, uint8_t **names, uint32_t *size)
{
    return sheng_sns_vfs_list_dir(&vfs, path, names, size);
}

void transport()
{
    static_assert(sizeof(QcomFastrpcMsg) == 40 && sizeof(QcomFastrpcInvokeRsp) == 12);
    QcomFastrpcMsg msg{};
    CHECK(qcom_fastrpc_iova(pa) == bus);
    CHECK(qcom_fastrpc_iova(0xfffff000ull) == 0x03000000fffff000ull);
    CHECK(qcom_fastrpc_build_attach_sns(nullptr, pa, 1, client, &msg) < 0);
    CHECK(qcom_fastrpc_build_attach_sns(page, 0, 1, client, &msg) < 0);
    CHECK(qcom_fastrpc_build_attach_sns(page, pa + 1, 1, client, &msg) < 0);
    CHECK(qcom_fastrpc_build_attach_sns(page, pa, 1, client, nullptr) < 0);
    constexpr uint64_t limit = uint64_t(1) << 32;
    CHECK(!qcom_fastrpc_build_attach_sns(page, limit - sizeof(page), 1, client, &msg));
    CHECK(msg.addr == 0x03000000fffff000ull);
    for (uint64_t invalid : {limit, limit + pa, UINT64_MAX & ~(uint64_t(4095))}) {
        CHECK(qcom_fastrpc_build_attach_sns(page, invalid, 1, client, &msg) < 0);
        CHECK(qcom_fastrpc_build_invoke0(page, invalid, 6, client, sns, 3, 3, &msg) < 0);
        CHECK(qcom_fastrpc_build_remotectl_open(page, invalid, 7, client, sns,
                                               "adsp_default_listener", nullptr, &msg) < 0);
    }
    CHECK(!qcom_fastrpc_build_attach_sns(page, pa, 4, client, &msg));
    CHECK(msg.addr == bus && msg.size == sizeof(page) && msg.ctx == 0x40002u);
    CHECK(msg.client_id == 0 && msg.tid == 1 && msg.handle == 1 && msg.sc == 0x10000u);
    auto *buf = reinterpret_cast<QcomFastrpcRemoteBuf *>(page);
    auto *pages = reinterpret_cast<QcomFastrpcPhyPage *>(page + 24);
    CHECK(buf->pv == 512 && buf->len == 4 && qcom_flis_r32(page + buf->pv) == client);
    CHECK(pages->addr == bus && pages->size == sizeof(page));

    uint32_t output = 0;
    constexpr char module[] = "adsp_default_listener";
    CHECK(qcom_fastrpc_build_remotectl_open(page, pa + 1, 7, client, sns, module, &output, &msg) < 0);
    CHECK(qcom_fastrpc_build_remotectl_open(page, pa, 7, client, sns, nullptr, &output, &msg) < 0);
    CHECK(!qcom_fastrpc_build_remotectl_open(page, pa, 7, client, sns, module, &output, &msg));
    CHECK(msg.addr == bus && msg.ctx == 0x70002u && msg.sc == 0x20200u);
    CHECK(msg.handle == 0 && msg.client_id == client && msg.tid == client);
    CHECK(buf[0].len == 8 && buf[1].len == sizeof(module) && buf[2].pv == output);
    CHECK(qcom_flis_r32(page + buf[0].pv) == sizeof(module));
    CHECK(qcom_flis_r32(page + buf[0].pv + 4) == 256 && buf[3].len == 256);
    CHECK(!std::memcmp(page + buf[1].pv, module, sizeof(module)));
    pages = reinterpret_cast<QcomFastrpcPhyPage *>(page + 96);
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(!(buf[i].pv % 128) && buf[i].pv + buf[i].len <= sizeof(page));
        CHECK(pages[i].addr == bus && pages[i].size == sizeof(page));
    }
    CHECK(qcom_fastrpc_build_invoke0(page, pa + 1, 6, client, sns, 3, 3, &msg) < 0);
    CHECK(!qcom_fastrpc_build_invoke0(page, pa, 6, client, sns, 3, 3, &msg));
    CHECK(msg.addr == bus && msg.ctx == 0x60002u && msg.handle == 3 && msg.sc == 0x3000000);
    uint8_t packet[13]{};
    qcom_flis_w64(packet + 1, msg.ctx);
    qcom_flis_w32(packet + 9, uint32_t(fileError));
    uint64_t ctx = 0;
    int32_t rv = 0;
    CHECK(qcom_fastrpc_parse_rsp(nullptr, 12, &ctx, &rv) < 0);
    CHECK(qcom_fastrpc_parse_rsp(packet + 1, 11, &ctx, &rv) < 0);
    CHECK(!qcom_fastrpc_parse_rsp(packet + 1, 12, &ctx, &rv) && ctx == msg.ctx && rv == fileError);

    auto next = [&](uint32_t n) {
        return qcom_flis_build_next2(&listener, heap, pa, client, sns, 123, 0, n, &msg);
    };
    CHECK(next(FLIS_PREV_CAP + 1) < 0 && next(UINT32_MAX) < 0);
    CHECK(qcom_flis_build_next2(&listener, heap, 0, client, sns, 0, 0, 0, &msg) < 0);
    CHECK(qcom_flis_build_next2(nullptr, heap, pa, client, sns, 0, 0, 0, &msg) < 0);
    constexpr uint64_t last = limit - FLIS_HEAP_MIN_BYTES;
    CHECK(!qcom_flis_build_next2(&listener, heap, last, client, sns, 0, 0, 0, &msg));
    CHECK(msg.addr == (last | (uint64_t(3) << 56)));
    for (uint64_t invalid : {pa + 1, last + 4096, limit, limit + pa, UINT64_MAX & ~(uint64_t(4095))})
        CHECK(qcom_flis_build_next2(&listener, heap, invalid, client, sns, 0, 0, 0, &msg) < 0);
    buf = reinterpret_cast<QcomFastrpcRemoteBuf *>(heap);
    pages = reinterpret_cast<QcomFastrpcPhyPage *>(heap + 96);
    for (uint32_t n : {0u, 1u, 4096u, 4097u, FLIS_PREV_CAP}) {
        CHECK(!next(n));
        CHECK(msg.addr == bus && msg.handle == 3 && msg.sc == 0x4020200u);
        CHECK(msg.ctx == ((uint64_t(listener.seq) << 16) | sns));
        CHECK(buf[1].len == n && buf[1].pv == (n ? FLIS_PREV_OFF : 0));
        CHECK(buf[2].pv == listener.out0_off && buf[3].len == FLIS_IN_CAP);
        CHECK(pages[0].addr == bus && pages[2].addr == bus);
        CHECK(pages[1].addr == (n ? bus + FLIS_PREV_OFF : 0));
        CHECK(pages[1].size == ((n + 4095u) & ~4095u));
        CHECK(pages[3].addr == bus + FLIS_IN_OFF && pages[3].size == FLIS_IN_CAP);
        CHECK(qcom_flis_r32(heap + buf[0].pv) == 123);
        CHECK(qcom_flis_r32(heap + buf[0].pv + 8) == n);
    }
}

using Bytes = std::vector<uint8_t>;
using Words = std::initializer_list<uint32_t>;
using Inputs = std::initializer_list<Bytes>;
Bytes words(Words values)
{
    Bytes b(4 * values.size());
    size_t pos = 0;
    for (uint32_t v : values) { qcom_flis_w32(b.data() + pos, v); pos += 4; }
    return b;
}
Bytes text(const std::string &s)
{
    return Bytes(s.c_str(), s.c_str() + s.size() + 1);
}

/* FastRPC next2 length words are unaligned. Only non-empty payloads are aligned. */
int32_t send(uint32_t handle, uint32_t method, Inputs in, Words out)
{
    uint8_t *p = heap + FLIS_IN_OFF;
    size_t pos = 0;
    for (const auto &b : in) {
        CHECK(pos + 4 <= FLIS_IN_CAP);
        qcom_flis_w32(p + pos, uint32_t(b.size()));
        pos += 4;
        if (!b.empty()) {
            pos = (pos + 7u) & ~size_t(7);
            CHECK(pos + b.size() <= FLIS_IN_CAP);
            std::memcpy(p + pos, b.data(), b.size());
            pos += b.size();
        }
    }
    for (uint32_t size : out) {
        CHECK(pos + 4 <= FLIS_IN_CAP);
        qcom_flis_w32(p + pos, size);
        pos += 4;
    }
    return qcom_flis_dispatch(&listener, heap, handle,
                              QCOM_FASTRPC_SCALARS(method, in.size(), out.size()), uint32_t(pos), &replyLength);
}
int32_t call(unsigned method, Inputs in, Words out = {})
{
    return send(FLIS_H_APPS_STD, method, in, out);
}
const uint8_t *reply(uint32_t size, unsigned index = 0)
{
    const uint8_t *p = heap + FLIS_PREV_OFF;
    uint32_t off = 0;
    for (;;) {
        CHECK(replyLength <= FLIS_PREV_CAP && off + 4 <= replyLength);
        const uint32_t n = qcom_flis_r32(p + off);
        off += 4;
        if (n) off = (off + 7u) & ~7u;
        CHECK(off <= replyLength && n <= replyLength - off);
        if (index-- == 0) { CHECK(n == size); return p + off; }
        off += n;
    }
}
int32_t openFile(const std::string &path, const std::string &mode)
{
    return call(0, {words({uint32_t(path.size() + 1), uint32_t(mode.size() + 1)}), text(path), text(mode)}, {4});
}
void writeBytes(unsigned fd, const Bytes &b)
{
    CHECK(!call(5, {words({fd, uint32_t(b.size())}), b}, {8}));
    CHECK(qcom_flis_r32(reply(8)) == b.size() && !qcom_flis_r32(reply(8) + 4));
}
constexpr char data[] = "/persist/sensors/registry/registry/";
constexpr char writable[] = "/persist/sensors/registry/registry/sample";
constexpr char config[] = "/odm/etc/sensor/config/profile";

void files()
{
    CHECK(!send(FLIS_H_REMOTECTL, 0, {words({9, 32}), text("apps_std")}, {8, 32}));
    CHECK(qcom_flis_r32(reply(8)) == FLIS_H_APPS_STD && !qcom_flis_r32(reply(8) + 4));
    CHECK(!send(FLIS_H_REMOTECTL, 0, {words({4, 32}), text("bad")}, {8, 32}));
    CHECK(qcom_flis_r32(reply(8) + 4) == uint32_t(FLIS_AEE_ENOSUCH));
    CHECK(!call(19, {words({}), text("ADSP_LIBRARY_PATH"), text(";"), text("sns_tppe.so"), text("rb")}, {4}));
    CHECK(qcom_flis_r32(reply(4)) == 1);
    CHECK(!call(4, {words({1, 99})}, {8, 8}));
    CHECK(qcom_flis_r32(reply(8)) == 3 && qcom_flis_r32(reply(8) + 4) == 1);
    CHECK(!std::memcmp(reply(8, 1), "lib", 3));
    CHECK(!call(3, {words({1})}));
    CHECK(!openFile(config, "r") && qcom_flis_r32(reply(4)) == 1);
    CHECK(!call(20, {words({1, 10})}, {4, 10}));
    CHECK(!std::memcmp(reply(10, 1), "line\n", 6));
    CHECK(!call(8, {words({1})}, {4}) && qcom_flis_r32(reply(4)) == 5);
    CHECK(!call(10, {words({1})}, {8}) && qcom_flis_r64(reply(8)) == 8);
    CHECK(!call(4, {words({1, 10})}, {8, 2}));
    CHECK(qcom_flis_r32(reply(8)) == 2 && !std::memcmp(reply(2, 1), "en", 2));
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    CHECK(!call(3, {words({1})}));
    CHECK(call(4, {words({1, 10})}, {8, 2}) == fileError);
    CHECK(!openFile(writable, "r+") && qcom_flis_r32(reply(4)) == 1);
    CHECK(!call(9, {words({1, 1, 0})}));
    writeBytes(1, {'x', 'y'});
    CHECK(!call(11, {words({1})}));
    CHECK(!call(4, {words({1, 4})}, {8, 4}) && !std::memcmp(reply(4, 1), "axyz", 4));
    CHECK(!call(3, {words({1})}));
    CHECK(!openFile(writable, "ab"));
    CHECK(!call(8, {words({1})}, {4}) && qcom_flis_r32(reply(4)) == 4);
    writeBytes(1, {'!'});
    CHECK(!call(3, {words({1})}));
    CHECK(!openFile(writable, "r"));
    CHECK(!call(4, {words({1, 5})}, {8, 5}) && !std::memcmp(reply(5, 1), "axyz!", 5));
    CHECK(!call(3, {words({1})}));
    CHECK(!openFile(writable, "w+"));
    CHECK(!call(10, {words({1})}, {8}) && !qcom_flis_r64(reply(8)));
    writeBytes(1, {});
    writeBytes(1, Bytes(SHENG_SNS_RW_MAX_BYTES, 7));
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    CHECK(!call(10, {words({1})}, {8}) && qcom_flis_r64(reply(8)) == SHENG_SNS_RW_MAX_BYTES);
    CHECK(!call(3, {words({1})}));
    CHECK(!call(31, {words({31}), text(writable)}, {96}));
    CHECK(qcom_flis_r64(reply(96) + 40) == SHENG_SNS_RW_MAX_BYTES);
    CHECK(!call(22, {words({1}), text(config)}, {1}) && *reply(1));
    CHECK(!call(22, {words({1}), text("/missing")}, {1}) && !*reply(1));
}

void directory()
{
    CHECK(call(26, {words({1}), text("/missing")}, {8}) == 2);
    CHECK(!call(26, {words({sizeof(data)}), text(data)}, {8}));
    CHECK(qcom_flis_r64(reply(8)) == 1);
    CHECK(call(28, {words({1, 0})}, {263}) == bad);
    CHECK(!call(28, {words({1, 0})}, {264}));
    CHECK(!std::memcmp(reply(264) + 4, "sample", 7) && !qcom_flis_r32(reply(264) + 260));
    CHECK(!call(28, {words({1, 0})}, {264}) && qcom_flis_r32(reply(264) + 260) == 1);
    CHECK(!call(27, {words({1, 0})}));
    CHECK(call(28, {words({1, 0})}, {264}) == 22);
}

void rejected()
{
    CHECK(openFile(config, "w") == fileError);
    CHECK(openFile(config, "a+") == fileError);
    CHECK(openFile("/persist/sensors/registry/registry/../sample", "w") == fileError);
    CHECK(openFile("", "r") == bad && openFile(config, "") == bad);
    for (const char *mode : {"x", "b", "+", "wa", "rr", "rbb", "w++", "read", "br", "rw+"})
        CHECK(openFile(writable, mode) != 0 && !listener.files[0].used);
    CHECK(openFile(std::string(data) + "absent", "r+") != 0);
    CHECK(openFile(std::string(data) + "absent", "rb+") != 0);
    CHECK(!call(22, {words({1}), text(std::string(data) + "absent")}, {1}) && !*reply(1));
    CHECK(call(24, {words({sizeof(writable)}), text(writable)}) == unsupported);
    CHECK(call(29, {words({sizeof(data), 0700}), text(data)}) == unsupported);
    CHECK(call(30, {words({sizeof(data)}), text(data)}) == unsupported);
    CHECK(call(31, {words({32, 1, 0})}) == unsupported);
    CHECK(call(31, {words({33, sizeof(writable), sizeof(config)}), text(writable), text(config)}) == unsupported);
    CHECK(!call(22, {words({1}), text(writable)}, {1}) && *reply(1));
    CHECK(openFile("/missing", "r") == fileError);
    CHECK(openFile(std::string(160, 'x'), "r") == fileError);
    const std::string longest = std::string("mnt/vendor") + data;
    const std::string accepted = longest + std::string(159 - longest.size(), 'x');
    CHECK(openFile(accepted + 'x', "w") == fileError);
    CHECK(!openFile(accepted, "w") && qcom_flis_r32(reply(4)) == 1);
    CHECK(!call(3, {words({1})}));
    CHECK(call(0, {{}, {'a', 0, 'b', 0}, text("r")}, {4}) == bad);
    CHECK(call(0, {{}, text(writable), {'r', 0, 'w', 0}}, {4}) == bad);
    CHECK(call(0, {{}, text(writable), {'r'}}, {4}) == bad);
    CHECK(call(0, {{}, text(writable), text("r")}, {3}) == bad);
    CHECK(call(31, {{31}, text(writable)}, {96}) == bad);
    CHECK(call(31, {words({31}), text("/missing")}, {96}) == fileError);
    CHECK(call(31, {words({36}), {}, {}, {}, {}}, {4}) == unsupported);
    CHECK(send(UINT32_MAX, 0, {}, {}) == unsupported);
    CHECK(call(8, {{1}}, {4}) == bad && call(10, {{1}}, {8}) == bad);
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    CHECK(call(5, {words({0, 1}), {7}}, {8}) == fileError);
    CHECK(call(5, {words({FLIS_MAX_FILES + 1, 1}), {7}}, {8}) == fileError);
    qcom_flis_set_write_cb(&listener, nullptr);
    CHECK(openFile(writable, "w") == fileError);
    qcom_flis_set_write_cb(&listener, writeFile);
    failAllocation = true;
    CHECK(openFile(writable, "w") == fileError && !listener.files[0].used);
    CHECK(openFile(writable, "r+") == fileError && !listener.files[0].used);
    CHECK(openFile(config, "r") == fileError && !listener.files[0].used);
    failAllocation = false;
    CHECK(!openFile(writable, "w") && qcom_flis_r32(reply(4)) == 1);
    CHECK(call(5, {words({1, 2}), {7}}, {8}) == fileError);
    listener.read_cb = nullptr;
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    listener.read_cb = readFile;
    listener.free_cb = nullptr;
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    listener.free_cb = [](void *ctx, uint8_t *p) { release(ctx, p); };
    listener.files[0].pos = UINT32_MAX;
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    listener.files[0].pos = 0;
    failAllocation = true;
    CHECK(call(5, {words({1, 1}), {7}}, {8}) == fileError);
    failAllocation = false;
    writeBytes(1, {'a'});
    CHECK(!call(3, {words({1})}));
}

void framing()
{
    const auto raw = [](unsigned in, unsigned out, unsigned len) {
        return qcom_flis_dispatch(&listener, heap, FLIS_H_ADSPMSGD,
                                  QCOM_FASTRPC_SCALARS(0, in, out), len, &replyLength);
    };
    uint8_t *input = heap + FLIS_IN_OFF;
    CHECK(raw(0, 0, FLIS_IN_CAP + 1) == bad);
    CHECK(raw(0, 0, UINT32_MAX) == bad);
    CHECK(raw(1, 0, 3) == bad && raw(0, 1, 3) == bad);
    CHECK(raw(FLIS_MAX_ARGS, 1, 0) == bad);
    qcom_flis_w32(input, 1);
    CHECK(raw(1, 0, 4) == bad && raw(1, 0, 8) == bad && !raw(1, 0, 9));
    qcom_flis_w32(input, UINT32_MAX);
    CHECK(raw(1, 0, FLIS_IN_CAP) == bad && raw(0, 1, 4) == bad);
    CHECK(replyLength == 0);
    qcom_flis_w32(input, FLIS_IN_CAP - 8);
    CHECK(!raw(1, 0, FLIS_IN_CAP) && raw(1, 0, FLIS_IN_CAP - 1) == bad);
    CHECK(!send(FLIS_H_ADSPMSGD, 0, {}, {FLIS_PREV_CAP - 8}) && replyLength == FLIS_PREV_CAP);
    CHECK(send(FLIS_H_ADSPMSGD, 0, {}, {FLIS_PREV_CAP - 7}) == bad);
    CHECK(send(FLIS_H_ADSPMSGD, 0, {}, {FLIS_PREV_CAP - 8, 0}) == bad);
    CHECK(send(FLIS_H_ADSPMSGD, 0, {}, {2, UINT32_MAX}) == bad);
    std::memset(input, 0, 4 * FLIS_MAX_ARGS);
    CHECK(!raw(FLIS_MAX_ARGS, 0, 4 * FLIS_MAX_ARGS));
}

void limits()
{
    for (unsigned i = 0; i < FLIS_MAX_FILES; ++i) {
        CHECK(!openFile(config, "rb"));
        CHECK(qcom_flis_r32(reply(4)) == i + 1);
    }
    CHECK(openFile(config, "rb") == fileError);
    for (unsigned i = 0; i < FLIS_MAX_DIRS; ++i) {
        CHECK(!call(26, {words({sizeof(data)}), text(data)}, {8}));
        CHECK(qcom_flis_r64(reply(8)) == i + 1);
    }
    CHECK(call(26, {words({sizeof(data)}), text(data)}, {8}) == 24);
}
} // namespace

int main()
{
    const ShengSensorRegFile entries[] = {
        {"mnt/vendor/persist/sensors/registry/registry/sample", reinterpret_cast<const uint8_t *>("abcz"), 4},
        {"odm/etc/sensor/config/profile", reinterpret_cast<const uint8_t *>("line\nend"), 8},
        {"usr/lib/qcom/adsp/sns_tppe.so", reinterpret_cast<const uint8_t *>("lib"), 3},
    };
    sheng_sns_vfs_init(&vfs, entries, 3, allocate, release, nullptr);
    qcom_flis_init(&listener, readFile, [](void *ctx, uint8_t *p) { release(ctx, p); },
                   statFile, listDir, nullptr, nullptr);
    qcom_flis_set_write_cb(&listener, writeFile);
    transport();
    files();
    directory();
    rejected();
    framing();
    limits();
    qcom_flis_shutdown(&listener);
    qcom_flis_shutdown(&listener);
    sheng_sns_vfs_shutdown(&vfs);
    CHECK(live == 0);
    std::printf("FastRPC synthetic host checks passed (%u)\n", checks);
}
