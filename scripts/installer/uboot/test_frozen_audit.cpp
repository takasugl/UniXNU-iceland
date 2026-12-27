// SPDX-License-Identifier: BSD-2-Clause-Patent
// Offline test harness. The caller authenticates the two immutable inputs.
// Only an inherited read-only regular file can supply physical chunks.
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
#include <vector>
#include "test_sha384.h"
#include "IcelandBootAudit.h"
#include "IcelandFrozenStore.h"
#ifdef ICELAND_TRIAL_REPLAY
#include "IcelandTrialDisk.h"
#endif

namespace {
using namespace iceland_system;
using iceland_audit::Result;

struct Source {
    int fd;
    uint64_t fault;
    bool injected = false;
    bool read(uint64_t b, uint32_t n, void *out) {
        assert(out && n && n <= 28 && b < kBlocks && n <= kBlocks-b);
        const size_t bytes = n*4096;
        if (pread(fd, out, bytes, off_t(b*4096)) != ssize_t(bytes)) return false;
        if (fault >= b && fault < b+n) {
            static_cast<uint8_t *>(out)[(fault-b)*4096] ^= 1;
            injected = true;
        }
        return true;
    }
};

struct Reader {
    Source source;
    Window window{};
    std::vector<uint8_t> index{};
    iceland_frozen::Store frozen{};
    // Neither the scratch bytes nor the hash context can alias the outer
    // stream that is computing a volume digest across many nested reads.
    Hash inner{};
    std::vector<uint8_t> staging = std::vector<uint8_t>(32*4096);
    bool rejected = false;

    bool read(uint64_t b, uint32_t n, void *dst) {
        if (!window.permits(b, n, false) || rejected) return false;
        if (!frozen.read(source, b, n, dst, staging.data(), inner.stream())) {
            rejected = true;
            return false;
        }
        return b || window.header(dst);
    }
    bool write(uint64_t, uint32_t, const void *) { abort(); }
    bool sync() { abort(); }
};

uint64_t number() {
    uint8_t data[8];
    assert(fread(data, 1, sizeof(data), stdin) == sizeof(data));
    return iceland_volume::checkpoint::u64(data);
}

#ifdef ICELAND_TRIAL_REPLAY
#include "test_live_native.inc"
#endif
const char *audit(Reader &io) {
    uint8_t digest[48], pin[48], container[16];
    assert(fread(digest, 1, sizeof(digest), stdin) == sizeof(digest));
    assert(fread(pin, 1, sizeof(pin), stdin) == sizeof(pin));
    assert(fread(container, 1, sizeof(container), stdin) == sizeof(container));
    const auto generation = number(), xid = number(), mapSize = number(), indexSize = number();
    assert(mapSize >= 272 && mapSize <= 240+(32u<<20));
    assert(indexSize >= 224 && indexSize <= 112+56*((kBlocks+31)/32));
    std::vector<uint8_t> map(mapSize);
    auto &index = io.index;
    index.resize(indexSize);
    assert(fread(map.data(), 1, mapSize, stdin) == mapSize);
    assert(fread(index.data(), 1, indexSize, stdin) == indexSize);
#ifndef ICELAND_TRIAL_REPLAY
    assert(getchar() == EOF && !ferror(stdin));
#endif
    if (!io.frozen.load(index.data(), index.size(), digest, pin, container, generation, xid,
                        io.inner.stream())) return "index";

    std::vector<uint8_t> scratch(iceland_audit::kScratch), bits((kPayload-1)*4096);
    persist::Overlay overlay{};
    // Window::resume requires the installed overlay profile. No reset,
    // writeback or writable file descriptor exists in this test.
    if (!io.window.open(kFirst, kLast, kBlocks, kPages*4096, kIdentity) ||
        overlay.open(io, kPages, kIdentity, false, bits.data(), false) != persist::Open::Resumed)
        return "overlay";
    if (!io.window.resume(overlay, true, 2, 1, 1, io, scratch.data())) return "resume";
    Hash outer;
    iceland_volume::Snapshot found{};
    const auto status = iceland_audit::check(io.window, overlay, io, map.data(), map.size(), pin,
                                            outer.stream(), scratch.data(), scratch.size(), &found);
    if (status != Result::Complete) {
        assert(!found.xid);
        switch (status) {
            case Result::Map: return "map";
            case Result::Before: return "checkpoint-before";
            case Result::Contents: return "contents";
            case Result::After: return "checkpoint-after";
            default: return "state";
        }
    }
    if (found.xid != xid || memcmp(found.container, container, 16)) return "scope";
    constexpr unsigned roles[] = {1, 64, 16, 8};
    for (unsigned i = 0; i < 4; ++i)
        if (!found.slots[i].page || !found.slots[i].xid || found.slots[i].role != roles[i])
            return "volumes";
#ifdef ICELAND_TRIAL_REPLAY
    iceland_audit::Pinned trust{outer.stream(),pin};
    return replay(io,overlay,map,trust,found);
#else
    return nullptr;
#endif
}
} // namespace

int main(int argc, char **argv) {
    assert(argc == 2);
    const int fd = atoi(argv[1]);
    struct stat info{};
    assert(fd > 2 && !fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_nlink == 1 &&
           info.st_size == (300LL<<30) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    const auto fault = number(); // An out-of-range sentinel disables test injection.
    Reader io{{fd, fault}};
    const auto *failure = audit(io);
    if (fault < kBlocks) {
        // A later metadata failure alone is insufficient. The physical
        // authenticator must reject the damaged chunk before returning it.
        assert(io.source.injected && io.rejected && failure);
    }
    if (failure) {
        puts(failure);
        return 1;
    }
    assert(!io.rejected && !io.source.injected);
    puts("frozen audit complete");
    return 0;
}
