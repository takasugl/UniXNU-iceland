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
#include "IcelandBinding.h"

using namespace iceland_system;
using iceland_audit::Result;
struct Reader {
    using Page = std::array<uint8_t, 4096>;
    int fd;
    Window window = {};
    std::map<uint64_t, Page> pending = {};
    iceland_volume::VolumeMap policy;
    unsigned bitmaps = 0;
    unsigned payloads = 0;
    bool loseSecond = false, failPayload = false, failBitmap = false, stopped = false;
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
        assert(!stopped);
        if (!window.permits(b, count, true) || !policy.valid() || count != 1 || !data) return false;
        if (b < kPayload) {
            Page previous;
            if (!read(b, 1, previous.data()) ||
                !policy.permitsBitmapChange(b-1, previous.data(), data, 4096)) return false;
            ++bitmaps;
            if (bitmaps == 2 && failBitmap) {
                stopped = true;
                return false;
            }
        } else {
            if (!policy.permitsWrite(b-kPayload, 1)) return false;
            if (++payloads == 2 && failPayload) {
                stopped = true;
                return false;
            }
            if (payloads == 2 && loseSecond) return true;
        }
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
    io.failPayload = !strcmp(argv[2], "fail-payload");
    io.failBitmap = !strcmp(argv[2], "fail-bitmap");
    io.loseSecond = !strcmp(argv[2], "lost-data");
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
    iceland_volume::Snapshot before{}, after{};
    Result result = iceland_audit::check(io.window, overlay, io, map.data(), map.size(), pin,
                                        sha.stream(), scratch.data(), scratch.size(), &before);
    assert((result == Result::Complete) == (before.xid != 0));
    if (!strcmp(argv[2], "replay") || io.failPayload || io.failBitmap || io.loseSecond) {
        if (result != Result::Complete) return 1;
        iceland_audit::Disk<Reader> view(overlay, io);
        Reader::Page oldNX, newNX;
        assert(view.single(&view, kMain, oldNX.data()));
        const auto stream = sha.stream();
        iceland_audit::Pinned trusted{stream, pin};
        assert(io.policy.load(map.data(), map.size(), iceland_audit::Pinned::match, &trusted));
        uint32_t steps;
        assert(fread(&steps, 4, 1, stdin) == 1 && steps && steps <= 8192);
        uint64_t previous = 0;
        Reader::Page data;
        std::map<uint64_t, Reader::Page> expected;
        const auto initial = overlay.present;
        for (unsigned i = 0; i < steps; ++i) {
            uint64_t page;
            assert(fread(&page, 8, 1, stdin) == 1 && fread(data.data(), 1, 4096, stdin) == 4096);
            if (io.failPayload || io.failBitmap) {
                assert(view.single(&view, page, expected[page].data()));
            } else expected[page] = data;
            if (page <= previous || !overlay.writePage(io, page, data.data())) {
                if (io.stopped) {
                    // Only the private staging area is discarded. This test
                    // cannot roll back writes to actual persistent storage.
                    assert(i == 1 && i+1 == steps && !io.pending.empty());
                    io.pending.clear();
                    break;
                }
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
        for (const auto &item : expected) {
            if (!view.single(&view, item.first, data.data()) || data != item.second) {
                puts("readback");
                return 1;
            }
        }
        result = iceland_audit::check(io.window, overlay, io, map.data(), map.size(), pin,
                                     sha.stream(), scratch.data(), scratch.size(), &after);
        if (result == Result::Complete) {
            if (io.stopped) {
                assert(overlay.present == initial && iceland_volume::sameSnapshot(before, after));
                puts("restored");
                return 1;
            }
            if (!view.single(&view, kMain, newNX.data()) ||
                !iceland_volume::validContainerAdvance(before, after, oldNX.data(), newNX.data(), oldNX.size())) {
                puts("transition");
                return 1;
            }
            fprintf(stderr, "checked transition %llu -> %llu\n",
                    (unsigned long long)before.xid, (unsigned long long)after.xid);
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
