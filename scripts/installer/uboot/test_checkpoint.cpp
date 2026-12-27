// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only. Read in-memory fixtures from stdin, never interpret a device path.
#include <array>
#include <cassert>
#ifdef NDEBUG
#error "Host checkpoint check requires assertions"
#endif
#include <cstdio>
#include <cstring>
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
    assert(!checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size(), &xid));
    if (!map.load(bytes.data(), size, verify, pin)) return 2;
    assert(!checkpointMatches(map, nullptr, &reader, scratch.data(), scratch.size()));
    assert(!checkpointMatches(map, Reader::read, &reader, nullptr, scratch.size()));
    assert(!checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size()-1));
    assert(!reader.calls);
    bool ok = checkpointMatches(map, Reader::read, &reader, scratch.data(), scratch.size(), &xid);
    assert(xid == (ok ? expected : UINT64_MAX));
    return ok ? 0 : 1;
}
