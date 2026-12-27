// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only. Read in-memory fixtures from stdin, never interpret a device path.
#include <array>
#include <cassert>
#ifdef NDEBUG
#error "Host checkpoint check requires assertions"
#endif
#include <cstdio>
#include <cstring>
#include <type_traits>
#include <vector>
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
#include <openssl/sha.h>
#endif
#include "IcelandCheckpoint.h"

using namespace iceland_volume;
using Page = std::array<uint8_t, 4096>;
struct Input {
    uint64_t page;
    Page bytes;
};
struct Reader {
    std::vector<Input> pages;
    unsigned calls = 0;
    const uint8_t *page(uint64_t index) const {
        for (const auto &item : pages) if (item.page == index) return item.bytes.data();
        return nullptr;
    }
    static bool read(void *ctx, uint64_t index, uint8_t *out) {
        auto &r = *static_cast<Reader *>(ctx);
        assert(index >= 262400 && index < 78380800 && ++r.calls <= 103);
        for (const auto &item : r.pages) {
            if (item.page == index) {
                memcpy(out, item.bytes.data(), item.bytes.size());
                return true;
            }
        }
        return false;
    }
};
static bool verify(void *pin, const uint8_t *data, size_t size) {
    uint8_t digest[48];
#if defined(__APPLE__)
    assert(CC_SHA384(data, static_cast<CC_LONG>(size), digest));
#else
    assert(SHA384(data, size, digest));
#endif
    return memcmp(pin, digest, sizeof(digest)) == 0;
}
static void receive(void *bytes, size_t size) {
    assert(fread(bytes, 1, size, stdin) == size);
}
static uint64_t little64(const uint8_t *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= uint64_t(p[i]) << (8*i);
    return value;
}
static void snapshot(const Snapshot &s, const Reader &reader, uint64_t expected) {
    static_assert(std::is_trivial<Snapshot>::value && std::is_standard_layout<Snapshot>::value);
    static_assert(std::is_trivial<Slot>::value && std::is_standard_layout<Slot>::value);
    constexpr uint64_t mainPage = 262400;
    const auto *nx = reader.page(mainPage);
    assert(nx && !memcmp(s.container, nx+72, 16) && s.xid == expected);
    assert(s.omap == mainPage+little64(nx+160));
    const auto *omap = reader.page(s.omap);
    assert(omap && s.leaf == mainPage+little64(omap+48) && reader.page(s.leaf));
    Snapshot copy = s;
    for (unsigned i = 0; i < 4; ++i) {
        const Slot &slot = s.slots[i];
        const auto *p = reader.page(slot.page);
        assert(p && slot.oid == little64(nx+184+8*i) && slot.oid == little64(p+8));
        assert(slot.xid == little64(p+16) && slot.role == (little64(p+964)&65535));
        assert(!memcmp(slot.uuid, p+240, 16) && !memcmp(slot.group, p+1008, 16));
        // Do not let padding bytes participate in identity.
        auto &v = copy.slots[i];
        auto *bytes = reinterpret_cast<unsigned char *>(&v);
        for (size_t j = offsetof(Slot, role)+sizeof(v.role); j < sizeof(v); ++j) bytes[j] ^= 1;
        assert(sameSnapshot(s, copy));
    }
    const auto different = [&](auto &field) {
        field ^= 1;
        assert(!sameSnapshot(s, copy) && !sameSnapshot(copy, s));
        field ^= 1;
    };
    different(copy.container[15]);
    different(copy.xid);
    different(copy.omap);
    different(copy.leaf);
    for (auto &slot : copy.slots) {
        different(slot.oid);
        different(slot.xid);
        different(slot.page);
        different(slot.uuid[15]);
        different(slot.group[15]);
        different(slot.role);
    }
}
int main() {
    uint8_t pin[48];
    uint32_t size, count;
    uint64_t expected;
    receive(pin, sizeof(pin));
    receive(&size, sizeof(size));
    receive(&count, sizeof(count));
    receive(&expected, sizeof(expected));
    assert(size <= 34u << 20 && count <= 120);
    Reader reader;
    std::vector<uint8_t> bytes(size), scratch(kCheckpointScratch);
    receive(bytes.data(), size);
    reader.pages.resize(count);
    for (auto &item : reader.pages) {
        receive(&item.page, sizeof(item.page));
        receive(item.bytes.data(), item.bytes.size());
    }
    assert(getchar() == EOF);
    VolumeMap map;
    uint64_t xid = UINT64_MAX;
    Snapshot result{};
    assert(!sameSnapshot(result, result));
    const auto cleared = [&]() {
        const auto *p = reinterpret_cast<const unsigned char *>(&result);
        for (size_t i = 0; i < sizeof(result); ++i) assert(!p[i]);
    };
    memset(&result, 0xaa, sizeof(result));
    assert(!checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size(), &xid, &result));
    cleared();
    if (!map.load(bytes.data(), size, verify, pin)) return 2;
    assert(!checkpointMatches(map, nullptr, &reader, scratch.data(), scratch.size()));
    assert(!checkpointMatches(map, Reader::read, &reader, nullptr, scratch.size()));
    assert(!checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size()-1));
    assert(!reader.calls);
    memset(&result, 0xaa, sizeof(result));
    bool ok = checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size(), &xid, &result);
    assert(xid == (ok ? expected : UINT64_MAX));
    if (ok) {
        snapshot(result, reader, expected);
        reader.calls = 0;
        Snapshot another{};
        assert(checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size(), nullptr, &another));
        assert(sameSnapshot(result, another));
        reader.calls = 0;
        assert(checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size(), &xid));
    } else cleared();
    return ok ? 0 : 1;
}
