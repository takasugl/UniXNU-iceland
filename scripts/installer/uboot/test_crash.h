// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Host-only fault injector. Opens only files this process creates inside
// a private test directory. No device mode, physical offsets or target path.
#include <sys/wait.h>
#include <cerrno>
#ifdef __APPLE__
#include <sys/clonefile.h>
#endif
#include "IcelandJournal.h"

namespace crash_lab {
using namespace iceland_redo;
enum Cut { Body, Prepared, Commit, MidData, Data, MidBits, Bits, MidRoot, Root, Done };
constexpr int interrupted = 83, invalid = 84;
inline void stop(Cut point, Cut wanted) { if (point == wanted) _exit(interrupted); }
inline bool readAt(int fd, void *p, size_t n, uint64_t offset) {
    return pread(fd, p, n, off_t(offset)) == ssize_t(n);
}
inline bool writeAt(int fd, const void *p, size_t n, uint64_t offset) {
    return pwrite(fd, p, n, off_t(offset)) == ssize_t(n);
}

struct File {
    const char *name;
    int dir;
    struct stat original{};
    int create(int source = -1) {
        int fd;
#ifdef __APPLE__
        if (source >= 0) {
            assert(fclonefileat(source, dir, name, 0) == 0);
            fd = openat(dir, name, O_RDWR|O_NOFOLLOW);
        } else
#else
        assert(source < 0);
#endif
        fd = openat(dir, name, O_CREAT|O_EXCL|O_NOFOLLOW|O_RDWR, 0600);
        assert(fd >= 0 && !fstat(fd, &original) && S_ISREG(original.st_mode) &&
               original.st_uid == geteuid() && original.st_nlink == 1);
        if (source >= 0) {
            struct stat old{};
            assert(!fstat(source, &old) && old.st_size == original.st_size &&
                   (old.st_dev != original.st_dev || old.st_ino != original.st_ino));
        }
        return fd;
    }
    int reopen(bool writable) const {
        const int fd = openat(dir, name, O_NOFOLLOW|O_NONBLOCK|(writable ? O_RDWR : O_RDONLY));
        struct stat st{};
        assert(fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
               st.st_dev == original.st_dev && st.st_ino == original.st_ino);
        return fd;
    }
    void discard() const {
        const int fd = reopen(false);
        assert(!unlinkat(dir, name, 0) && !close(fd));
    }
};

template<class Task> void child(Task task, int expected) {
    const pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) _exit(task() ? 0 : invalid);
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    assert(waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == expected);
}

struct Handle {
    int fd;
    ~Handle() { assert(!close(fd)); }
};

// Split after the first differing byte only if another differing byte
// remains. A page with one changed byte cannot produce a mixed page.
inline size_t split(const Record &r) {
    size_t offset = 0;
    for (size_t i = 0; i < kPage; ++i) {
        if (r.oldPage[i] == r.newPage[i]) continue;
        if (offset) return offset;
        offset = i+1;
    }
    return 0;
}

struct Target {
    int fd;
    Cut cut;
    const VolumeMap &map;
    const std::vector<Record> &frozen;
    size_t writes = 0;
    bool read(uint64_t block, uint8_t *p) { return readAt(fd, p, kPage, block*kPage); }
    bool write(uint64_t block, const uint8_t *p, Phase stage) {
        const auto *r = find(frozen.data(), frozen.size(), block);
        if (!r || !block || block >= kPayload+kEnd || !p || phase(*r) != stage ||
            memcmp(p, r->newPage, kPage)) return false;
        if (block < kPayload) {
            if (!map.permitsBitmapChange(block-1, r->oldPage, r->newPage, kPage)) return false;
        } else if (block < kPayload+kMain || !map.permitsWrite(block-kPayload, 1)) return false;
        ++writes;
        const Cut midway = stage == Phase::Primary ? MidRoot : stage == Phase::Bitmap ? MidBits : MidData;
        if (cut == midway && split(*r)) {
            assert(writeAt(fd, p, split(*r), block*kPage));
            stop(midway, cut);
        }
        return writeAt(fd, p, kPage, block*kPage);
    }
    bool sync(Phase phase) {
        if (fsync(fd)) return false;
        stop(phase == Phase::Primary ? Root : phase == Phase::Bitmap ? Bits : Data, cut);
        return true;
    }
};

struct Trial {
    const Snapshot &before, &after;
    const uint8_t (&pin)[48];
    const VolumeMap &map;
    std::vector<Record> records;
    Marker receipt{};

    // Simulate a restart in a separate process. The expected receipt and
    // identities come from the parent, not from the file being replayed.
    bool recover(const File &log, const File &disk, Cut point, bool noWrites = false) const {
        Handle journal{log.reopen(false)};
        Marker marker{}, scratch{};
        struct stat st{};
        if (fstat(journal.fd, &st) || st.st_size != off_t(kPage + records.size()*sizeof(Record)) ||
            !readAt(journal.fd, marker.bytes, kPage, 0)) return false;
        if (iceland_volume::checkpoint::empty(marker.bytes, kPage)) return false;
        std::vector<Record> saved(records.size());
        if (!readAt(journal.fd, saved.data(), saved.size()*sizeof(Record), kPage)) return false;
        Target io{disk.reopen(true), point, map, records};
        Hash hash;
        const bool ok = replay(io, before, after, pin, map, saved.data(), saved.size(),
                               hash.stream(), receipt, marker, scratch);
        assert(!noWrites || !io.writes);
        return close(io.fd) == 0 && ok;
    }

    void verify(const File &disk, bool changed) const {
        Target io{disk.reopen(false), Done, map, records};
        uint8_t page[kPage];
        for (const auto &r : records)
            assert(io.read(block(r), page) && !memcmp(page, changed ? r.newPage : r.oldPage, kPage));
        assert(!close(io.fd));
    }

    void torn(const File &disk, Cut cut) const {
        Handle image{disk.reopen(false)};
        const auto stage = cut == MidRoot ? Phase::Primary : cut == MidBits ? Phase::Bitmap : Phase::Payload;
        for (const auto &r : records) {
            if (phase(r) != stage || !split(r)) continue;
            uint8_t page[kPage];
            assert(readAt(image.fd, page, kPage, block(r)*kPage) && compatible(r, page) &&
                   memcmp(page, r.oldPage, kPage) && memcmp(page, r.newPage, kPage));
            return;
        }
        abort();
    }

    using Recheck = void (*)(int, void *);
    void run(int dir, Cut cut, int source, unsigned fault = 0,
             Recheck check = nullptr, void *context = nullptr) const {
        File log{"journal", dir}, disk{"target", dir};
        const int fd = disk.create(source);
        // Fast runs project only touched physical blocks, including bitmaps.
        // A final run on macOS uses a whole APFS clone of the packed store.
        if (source < 0) {
            for (const auto &r : records) assert(writeAt(fd, r.oldPage, kPage, block(r)*kPage));
        }
        assert(!fsync(fd) && !close(fd));
        const size_t size = records.size()*sizeof(Record);
        const int j = log.create();
        assert(!ftruncate(j, off_t(kPage+size)) && !fsync(j) && !close(j) && !fsync(dir));
        child([&] {
            int out = log.reopen(true);
            const auto first = size/2;
            const auto *raw = reinterpret_cast<const uint8_t *>(records.data());
            assert(writeAt(out, raw, first, kPage));
            stop(Body, cut);
            assert(writeAt(out, raw+first, size-first, kPage+first) && !fsync(out));
            std::vector<Record> check(records.size());
            assert(readAt(out, check.data(), size, kPage) && !memcmp(check.data(), raw, size));
            stop(Prepared, cut);
            assert(writeAt(out, receipt.bytes, kPage, 0) && !fsync(out) && !close(out));
            stop(Commit, cut);
            return recover(log, disk, cut);
        }, cut == Done ? 0 : interrupted);
        if (cut == MidData || cut == MidBits || cut == MidRoot) torn(disk, cut);
        if (fault) {
            assert(cut == Commit);
            const int out = log.reopen(true);
            if (fault == 3) assert(!ftruncate(out, off_t(kPage+size-1)));
            else {
                uint8_t byte;
                const size_t where = fault == 1 ? 99 : kPage+size-1;
                assert(readAt(out, &byte, 1, where));
                byte ^= 1;
                assert(writeAt(out, &byte, 1, where));
            }
            assert(!fsync(out) && !close(out));
        }
        const bool valid = cut >= Commit && !fault;
        // A lost/invalid commit is not authority even to roll back. Here
        // the independent test checks that those trials left the old bytes.
        if (cut == Commit && !fault) {
            child([&] { return recover(log, disk, MidRoot); }, interrupted);
            torn(disk, MidRoot);
        }
        child([&] { return recover(log, disk, Done, !valid); }, valid ? 0 : invalid);
        verify(disk, valid);
        if (valid) {
            // Repeated recovery must read back the same pages without rewriting.
            child([&] { return recover(log, disk, Done, true); }, 0);
            verify(disk, true);
            if (source >= 0) {
                Handle reopened{disk.reopen(false)};
                assert(check);
                check(reopened.fd, context);
            }
        }
        disk.discard();
        log.discard();
    }
};

inline void faults(const Trial &trial);

template<class Reader> void exercise(const Reader &input, const Snapshot &before, const Snapshot &after,
                                     const uint8_t (&pin)[48], Trial::Recheck check, void *context) {
    Trial trial{before, after, pin, input.policy, {}};
    bool bits = false;
    for (const auto &item : input.pending) {
        Record r{};
        put(r.address, item.first);
        assert(readAt(input.fd, r.oldPage, kPage, item.first*kPage));
        memcpy(r.newPage, item.second.data(), kPage);
        trial.records.push_back(r);
        if (phase(r) == Phase::Bitmap && split(r)) bits = true;
    }
    Hash hash;
    assert(seal(before, after, pin, input.policy, trial.records.data(), trial.records.size(),
                hash.stream(), trial.receipt));
    faults(trial);
    char path[] = "./recovery.XXXXXX";
    assert(mkdtemp(path));
    const int dir = open(path, O_RDONLY|O_NOFOLLOW|O_DIRECTORY);
    assert(dir >= 0);
    for (auto point : {Body,Prepared,Commit,MidData,Data,MidBits,Bits,MidRoot,Root,Done}) {
        if (point == MidBits && !bits) continue;
        trial.run(dir, point, -1);
    }
    for (unsigned fault = 1; fault <= 3; ++fault) trial.run(dir, Commit, -1, fault);
#ifdef __APPLE__
    trial.run(dir, Commit, input.fd, 0, check, context);
    fprintf(stderr, "whole-store clone reopened and audited\n");
#else
    (void)check;
    (void)context;
    fprintf(stderr, "changed-page projection only, no whole-store clone\n");
#endif
    if (!bits) fprintf(stderr, "no multi-byte bitmap change, omitted torn bitmap trial\n");
    assert(!close(dir) && !rmdir(path));
    fprintf(stderr, "private redo records=%zu cut points=%u rejected corrupt journals=3\n",
            trial.records.size(), bits ? 9u : 8u);
}
} // namespace crash_lab
