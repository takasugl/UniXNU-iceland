// SPDX-License-Identifier: BSD-2-Clause-Patent
// Only the map/pin fixtures from test_volume_verifier.py. Logical reads
// below synthesize a page from its index, never opening a disk.
#include <cassert>
#ifdef NDEBUG
#error "Host volume check requires assertions"
#endif
#include <cstdio>
#include <cstring>
#include <vector>
#include "test_sha384.h"

struct Disk {
    unsigned reads = 0, failed = 0, shortRead = 0, corrupted = 0, peak = 0;
    uint64_t pages = 0, badPage = 0;
    static size_t read(void *ctx, uint64_t first, uint32_t count, void *dst) {
        auto &d = *static_cast<Disk *>(ctx);
        assert(first > 262400 && first < 78380800 && count && count <= 1024 && count <= 78380800-first);
        if (++d.reads == d.failed) return 0;
        if (count > d.peak) d.peak = count;
        d.pages += count;
        auto *p = static_cast<uint8_t *>(dst);
        for (uint64_t i = first; i < first+count; ++i)
            for (unsigned j = 0; j < 4096; j += 8) {
                for (unsigned k = 0; k < 8; ++k) *p++ = uint8_t(i >> (k*8));
            }
        if (d.badPage >= first && d.badPage < first+count)
            static_cast<uint8_t *>(dst)[(d.badPage-first)*4096] ^= 1;
        if (d.reads == d.corrupted) p[-1] ^= 1;
        return count*4096 - (d.reads == d.shortRead);
    }
};

static std::vector<uint8_t> input(const char *name) {
    FILE *f = fopen(name, "rb");
    assert(f && !fseek(f, 0, SEEK_END));
    long length = ftell(f);
    assert(length > 0 && length <= 4096 && !fseek(f, 0, SEEK_SET));
    std::vector<uint8_t> result(length);
    assert(fread(result.data(), 1, result.size(), f) == result.size());
    fclose(f);
    return result;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    auto raw = input("map"), pin = input("pin");
    assert(pin.size() == 48);
    std::vector<uint8_t> scratch(1025*4096);
    auto run = [&](Hash &sha, Disk &disk, size_t bytes) {
        return VolumeVerifier::verify(raw.data(), raw.size(), pin.data(), pin.size(), sha.stream(),
                                      Disk::read, &disk, scratch.data(), bytes);
    };
    Hash h;
    Disk d;
    if (!strcmp(argv[1], "before-read")) {
        assert(!run(h, d, 4096) && !d.reads);
    } else if (!strcmp(argv[1], "bad-entry")) {
        assert(!run(h, d, 4096) && d.reads);
    } else if (!strcmp(argv[1], "aligned")) {
        auto check = [&](Hash &sha, Disk &disk) {
            return VolumeVerifier::verify(raw.data(), raw.size(), pin.data(), pin.size(), sha.stream(),
                                          Disk::read, &disk, scratch.data(), 32*4096, 2393);
        };
        // System: [1,7), [7,39). Preboot: a fresh [7,39), then the last 25 pages.
        assert(check(h,d) && h.finishes == 3 && d.reads == 4 && d.peak == 32 && d.pages == 95);
        assert(check(h,d) && h.finishes == 6 && d.reads == 8 && d.pages == 190);
        for (unsigned n = 1; n <= 4; ++n) {
            Disk failed, partial;
            failed.failed = partial.shortRead = n;
            assert(!check(h,failed) && failed.reads == n);
            assert(!check(h,partial) && partial.reads == n);
        }
        for (size_t bytes : {31*4096, 32*4096-1, 32*4096+1, 33*4096}) {
            Disk wrong;
            assert(!VolumeVerifier::verify(raw.data(), raw.size(), pin.data(), pin.size(), h.stream(),
                                           Disk::read, &wrong, scratch.data(), bytes, 2393));
            assert(!wrong.reads);
        }
        const uint64_t claimed[] = {262404, 262405, 262406, 262407, 262408, 262409, 262410, 262411,
                                    262412, 262413, 262414, 262415, 262425, 262426, 78380798, 78380799};
        for (uint64_t page : claimed) {
            Disk bad;
            bad.badPage = page;
            assert(!check(h,bad));
        }
        Disk skipped;
        skipped.badPage = 262416;
        assert(check(h,skipped) && skipped.reads == 4);
    } else if (!strcmp(argv[1], "large")) {
        assert(run(h, d, scratch.size()) && d.pages == 1043 && d.peak == 1024 && h.finishes == 3);
    } else if (!strcmp(argv[1], "faults")) {
        assert(run(h, d, 4096) && d.reads == 18);
        for (unsigned n = 1; n <= h.calls; ++n) {
            Hash broken;
            broken.fail = n;
            Disk source;
            assert(!run(broken, source, 4096) && broken.calls == n);
        }
        for (unsigned n = 1; n <= d.reads; ++n) {
            Hash sha;
            Disk source;
            source.failed = n;
            assert(!run(sha, source, 4096) && source.reads == n);
            source = {};
            source.shortRead = n;
            assert(!run(sha, source, 4096) && source.reads == n);
            source = {};
            source.corrupted = n;
            assert(!run(sha, source, 4096));
        }
    } else {
        assert(!strcmp(argv[1], "normal"));
        assert(!run(h, d, 4095));
        assert(!run(h, d, SIZE_MAX));
        for (unsigned i = 0; i < 8; ++i) {
            auto sha = h.stream();
            if (i == 0) sha.begin = nullptr;
            if (i == 1) sha.update = nullptr;
            if (i == 2) sha.finish = nullptr;
            assert(!VolumeVerifier::verify(raw.data(), raw.size(), i == 3 ? nullptr : pin.data(),
                    i == 4 ? 47 : 48, sha, i == 5 ? nullptr : Disk::read, &d,
                    i == 6 ? nullptr : i == 7 ? raw.data() : scratch.data(), 4096));
        }
        assert(!d.reads);
        assert(run(h, d, 3*4096+49) && d.pages == 18 && d.peak == 3 && h.finishes == 3);
    }
}
