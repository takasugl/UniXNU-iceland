// SPDX-License-Identifier: BSD-2-Clause-Patent
// Test only. A read-only regular sparse file is inherited from Python.
// Neither the host disk nor the device is opened by the C++ program.
#include <cassert>
#ifdef NDEBUG
#error "Host audit requires assertions"
#endif
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <array>
#include <map>
#include <vector>
#include "test_sha384.h"
#include "IcelandBootAudit.h"

using namespace iceland_system;
using iceland_audit::Result;
struct Reader {
    using Page = std::array<uint8_t, 4096>;
    int fd;
    Window window = {};
    std::map<uint64_t, Page> pending = {};
    iceland_volume::VolumeMap policy;
    unsigned bitmaps = 0;
    unsigned pass = 0;
    bool interrupt = false;
    bool read(uint64_t b, uint32_t n, void *out) {
        assert(window.permits(b, n, false));
        if (b == kPayload+kMain && interrupt && ++pass == 3) return false;
        const auto bytes = n * 4096ULL;
        if (pread(fd, out, bytes, b*4096ULL) != ssize_t(bytes)) return false;
        for (auto it = pending.lower_bound(b); it != pending.end() && it->first < b+n; ++it)
            memcpy(static_cast<uint8_t *>(out)+(it->first-b)*4096, it->second.data(), 4096);
        return b || window.header(out);
    }
    // The physical input is permanently read-only. Stage a bounded delta
    // in memory for one final-state rehearsal, never forward a disk write.
    bool write(uint64_t b, uint32_t count, const void *data) {
        if (!window.permits(b, count, true) || !policy.valid() || count != 1 || !data) return false;
        if (b < kPayload) {
            Page previous;
            if (!read(b, 1, previous.data()) ||
                !policy.permitsBitmapChange(b-1, previous.data(), data, 4096)) return false;
            ++bitmaps;
        } else if (!policy.permitsWrite(b-kPayload, 1)) return false;
        memcpy(pending[b].data(), data, 4096);
        return true;
    }
    bool sync() { abort(); }
};
int main(int argc, char **argv) {
    assert(argc == 3);
    Reader io{};
    io.fd = atoi(argv[1]);
    struct stat st;
    assert(io.fd > 2 && !fstat(io.fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
           st.st_size == (300LL<<30) && (fcntl(io.fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    io.interrupt = !strcmp(argv[2], "late");
    uint8_t pin[48];
    uint32_t size;
    assert(fread(pin, 1, sizeof(pin), stdin) == sizeof(pin) && fread(&size, 4, 1, stdin) == 1);
    assert(size >= 272 && size <= 240+(32u<<20));
    std::vector<uint8_t> map(size), scratch(iceland_audit::kScratch), bits((kPayload-1)*4096);
    assert(fread(map.data(), 1, size, stdin) == size);
    persist::Overlay overlay{};
    if (!io.window.open(kFirst, kLast, kBlocks, kPages*4096, kIdentity) ||
        overlay.open(io, kPages, kIdentity, false, bits.data()) != persist::Open::Resumed ||
        !io.window.resume(overlay, true, 2, 1, 1, io, scratch.data())) {
        puts("geometry");
        return 1;
    }
    Hash sha;
    Result result = iceland_audit::check(io.window, overlay, io, map.data(), map.size(), pin,
                                        sha.stream(), scratch.data(), scratch.size());
    if (!strcmp(argv[2], "replay")) {
        if (result != Result::Complete) return 1;
        const auto stream = sha.stream();
        iceland_audit::Pinned trusted{stream, pin};
        assert(io.policy.load(map.data(), map.size(), iceland_audit::Pinned::match, &trusted));
        uint32_t steps;
        assert(fread(&steps, 4, 1, stdin) == 1 && steps && steps <= 8192);
        uint64_t previous = 0;
        Reader::Page data;
        for (unsigned i = 0; i < steps; ++i) {
            uint64_t page;
            assert(fread(&page, 8, 1, stdin) == 1 && fread(data.data(), 1, 4096, stdin) == 4096);
            if (page <= previous || !overlay.writePage(io, page, data.data())) {
                puts("protected write");
                return 1;
            }
            previous = page;
        }
        // Drop the live presence state and reconstruct it from the original
        // file plus only those bitmap blocks actually published by commitRun.
        io.window = {};
        memset(bits.data(), 0, bits.size());
        overlay = {};
        assert(io.window.open(kFirst, kLast, kBlocks, kPages*4096, kIdentity) &&
               overlay.open(io, kPages, kIdentity, false, bits.data()) == persist::Open::Resumed &&
               io.window.resume(overlay, true, 2, 1, 1, io, scratch.data()));
        result = iceland_audit::check(io.window, overlay, io, map.data(), map.size(), pin,
                                     sha.stream(), scratch.data(), scratch.size());
        if (result == Result::Complete) {
            fprintf(stderr, "memory-only replay pages=%u bitmap writes=%u\n", steps, io.bitmaps);
        }
    }
    assert(getchar() == EOF);
    switch (result) {
        case Result::Complete: puts("read-only audit complete"); return 0;
        case Result::Map: puts("map"); break;
        case Result::Before: puts("checkpoint-before"); break;
        case Result::Contents: puts("contents"); break;
        case Result::After: puts("checkpoint-after"); break;
        default: puts("state"); break;
    }
    return 1;
}
