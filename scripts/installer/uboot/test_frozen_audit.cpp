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
#include "IcelandFrozenSession.h"
#ifdef ICELAND_INDEXED_TRIAL
#include "IcelandIndexedBoot.h"
#endif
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
    uint64_t pages = 0, commands = 0;
    bool read(uint64_t b, uint32_t n, void *out) {
        assert(out && n && n <= 28 && b < kBlocks && n <= kBlocks-b);
        const size_t bytes = n*4096;
        if (pread(fd, out, bytes, off_t(b*4096)) != ssize_t(bytes)) return false;
        pages += n;
        ++commands;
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
    iceland_frozen::Session frozen{};
    // Neither the scratch bytes nor the hash context can alias the outer
    // stream that is computing a volume digest across many nested reads.
    Hash inner{};
    std::vector<uint8_t> staging = std::vector<uint8_t>(32*4096);
    bool rejected = false;

    bool read(uint64_t b, uint32_t n, void *dst) {
        if (!window.permits(b, n, false) || rejected) return false;
#ifdef ICELAND_INDEXED_TRIAL
        if (!frozen.readIndexed(source, b, n, dst, staging.data(), inner.stream())) {
#else
        if (!frozen.read(source, b, n, dst, staging.data(), inner.stream())) {
#endif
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
    if (!io.frozen.open(index.data(), index.size(), digest, pin, container, generation, xid,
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
#ifdef ICELAND_INDEXED_TRIAL
    const auto status = iceland_audit::indexed(io.window, overlay, io, map.data(), map.size(), pin,
                                              outer.stream(), scratch.data(), scratch.size(), &found,
                                              container, xid);
    if (status != Result::Indexed) {
#else
    const auto status = iceland_audit::check(io.window, overlay, io, map.data(), map.size(), pin,
                                            outer.stream(), scratch.data(), scratch.size(), &found);
    if (status != Result::Complete) {
#endif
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
#ifdef ICELAND_INDEXED_TRIAL
    if (!io.frozen.publish(1,found)) return "publish";
    // An untouched payload chunk must be verified on its very first use.
    if (io.source.fault < kBlocks) {
        assert(!io.source.injected && !io.rejected);
        memset(scratch.data(), 0x5a, 4096);
        assert(!io.read(io.source.fault, 1, scratch.data()));
        assert(io.source.injected && io.rejected);
        for (size_t i=0; i<4096; ++i) assert(scratch[i] == 0x5a);
        uint64_t provider;
        assert(!io.frozen.request(provider,found));
        const auto calls = io.source.commands;
        assert(!io.frozen.readIndexed(io.source, 1, 1, scratch.data(), io.staging.data(), io.inner.stream()));
        assert(io.source.commands == calls);
        return "deferred";
    }
#endif
#ifdef ICELAND_TRIAL_REPLAY
    iceland_audit::Pinned trust{outer.stream(),pin};
    return replay(io,overlay,map,trust,found);
#else
    return nullptr;
#endif
}
} // namespace

int main(int argc, char **argv) {
    assert(argc == 2 || (argc == 3 && !strcmp(argv[2], "metrics")));
    const int fd = atoi(argv[1]);
    struct stat info{};
    assert(fd > 2 && !fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_nlink == 1 &&
           info.st_size == (300LL<<30) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY);
    const auto fault = number(); // An out-of-range sentinel disables test injection.
    Reader io{{fd, fault}};
    const auto *failure = audit(io);
    if (argc == 3)
        printf("%llu %llu\n", (unsigned long long)io.source.pages, (unsigned long long)io.source.commands);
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
#ifdef ICELAND_INDEXED_TRIAL
    puts("indexed metadata verified");
#else
    puts("frozen audit complete");
#endif
    return 0;
}
