// SPDX-License-Identifier: BSD-2-Clause-Patent
// The host test stages no bytes. Its map comes exclusively from test_write_batch.py.
#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <mutex>
#include <new>
#include <thread>
#include <type_traits>
#include "IcelandWriteBatch.h"
#include "test_sha384.h"

using namespace iceland_volume;
constexpr uint64_t first = 262400, end = 78380800, version = 79;
static_assert(!std::is_copy_constructible<Batch>::value && !std::is_move_assignable<Batch>::value);

static bool verify(void *pin, const uint8_t *bytes, size_t length) {
    Hash context;
    auto h = context.stream();
    uint8_t actual[48];
    return h.begin(h.ctx) && h.update(h.ctx, bytes, length) &&
           h.finish(h.ctx, actual) && !memcmp(pin, actual, sizeof(actual));
}

static void closed(Batch &b, const VolumeMap &map) {
    WriteTicket t{};
    assert(!b.reserve(first, 1, t));
    assert(!b.begin(map, version));
    assert(!b.finish(t, true));
    assert(!b.seal(version));
}

static void ranges(const VolumeMap &map) {
    for (const Range r : {Range{0, 1}, {256, 1}, {first-1, 2}, {end, 1}, {end-31, 32},
                          {UINT64_MAX, 2}, {UINT64_MAX-1, 32}, {first, 0}, {first, 33},
                          {first, UINT32_MAX}, {first+100, 1}, {first+101, 1}, {first+99, 2},
                          {first+80, 32}, {first+200, 3}, {first+199, 2}, {first+202, 2}}) {
        Batch b{};
        WriteTicket t{};
        assert(b.begin(map, version));
        assert(!b.reserve(r.start, static_cast<uint32_t>(r.count), t));
        closed(b, map);
    }
    Batch b{};
    WriteTicket t{};
    assert(b.begin(map, version));
    for (uint64_t page : {first, first+68, first+102, first+168, first+203, end-32})
        assert(b.reserve(page, 32, t) && b.finish(t, true));
    assert(b.seal(version));
}

static void capacity(const VolumeMap &map) {
    for (bool tooMany : {false, true}) {
        Batch b{};
        WriteTicket t{};
        assert(b.begin(map, version));
        for (unsigned i = 0; i < 255; ++i)
            assert(b.reserve(first, 32, t) && b.finish(t, true));
        assert(b.reserve(first, 31, t) && b.finish(t, true));
        assert(b.reserve(first, 1, t));
        if (tooMany) {
            WriteTicket extra{};
            assert(!b.reserve(first+1, 1, extra));
            assert(!b.finish(t, true));
            closed(b, map);
        } else assert(b.finish(t, true) && b.seal(version));
    }
    Batch b{};
    assert(b.begin(map, version));
    WriteTicket tickets[9]{};
    for (unsigned i = 0; i < 8; ++i) assert(b.reserve(first+i, 1, tickets[i]));
    assert(!b.reserve(first+8, 1, tickets[8]));
    closed(b, map);
}

static void overlap(const VolumeMap &map) {
    for (unsigned i = 0; i < 48; ++i) {
        for (uint32_t n = 1; n <= 32; ++n) {
            Batch b{};
            WriteTicket a{}, c{};
            assert(b.begin(map, version) && b.reserve(first+16, 10, a));
            const bool separate = i+n <= 16 || i >= 26;
            assert(b.reserve(first+i, n, c) == separate);
            if (separate) assert(b.finish(c, true) && b.finish(a, true) && b.seal(version));
            else assert(!b.finish(a, true) && !b.seal(version));
        }
    }
}

static void tickets(const VolumeMap &map) {
    WriteTicket t{}, other{};
    Batch a{};
    assert(a.begin(map, version) && a.reserve(first, 2, t));
    const WriteTicket saved = t;
    assert(a.finish(t, true));
    assert(!a.finish(saved, true) && !a.seal(version));
    Batch b{};
    assert(b.begin(map, version) && b.reserve(first, 2, t) && b.finish(t, true));
    assert(b.reserve(first, 2, other));
    assert(!b.finish(t, true) && !b.finish(other, true) && !b.seal(version));
    Batch c{};
    assert(c.begin(map, version) && c.reserve(first, 2, t));
    assert(!c.finish(saved, true) && !c.finish(t, true) && !c.seal(version));
    alignas(Batch) unsigned char address[sizeof(Batch)];
    auto *p = new(address) Batch{};
    assert(p->begin(map, version) && p->reserve(first, 2, t) && p->finish(t, true) && p->seal(version));
    p->~Batch();
    p = new(address) Batch{};
    assert(p->begin(map, version) && p->reserve(first, 2, other));
    assert(!p->finish(t, true) && !p->finish(other, true) && !p->seal(version));
    p->~Batch();
}

static void state(const VolumeMap &map) {
    Batch wrong{}, inactive{}, already{}, empty{}, invalid{}, expired{};
    WriteTicket t{}, absent{};
    VolumeMap none{};
    assert(!wrong.begin(none, version) && !wrong.begin(map, version));
    assert(!inactive.reserve(first, 1, t) && !inactive.begin(map, version));
    assert(already.begin(map, version) && !already.begin(map, version));
    assert(empty.begin(map, version) && !empty.seal(version));
    assert(!invalid.begin(map, 0) && !expired.begin(map, UINT64_MAX));
    for (uint64_t xid : {uint64_t(0), version-1, version+1, uint64_t(UINT64_MAX)}) {
        Batch b{};
        assert(b.begin(map, version) && b.reserve(first, 1, t) && b.finish(t, true));
        assert(!b.seal(xid) && !b.seal(version));
    }
    for (unsigned mode = 0; mode < 6; ++mode) {
        Batch b{};
        auto view = map;
        assert(b.begin(view, version) && b.reserve(first, 1, t));
        switch (mode) {
        case 0: b.reject(); break;
        case 1: assert(!b.seal(version)); break;
        case 2: assert(!b.finish(t, false)); break;
        case 3: assert(!b.finish(absent, true)); break;
        case 4: view = {}; break;
        case 5: assert(b.finish(t, true)); view = {}; assert(!b.seal(version)); break;
        }
        assert(!b.finish(t, true) && !b.seal(version));
        closed(b, map);
    }
    Batch sealed{};
    assert(sealed.begin(map, version) && sealed.reserve(first, 1, t) && sealed.finish(t, true));
    assert(sealed.seal(version));
    sealed.reject();
    closed(sealed, map);
}

static void threads(const VolumeMap &map) {
    // Synchronize only API calls. All eight reservations remain outstanding
    // until the last thread arrives, then complete in deliberately mixed order.
    constexpr unsigned workers = 8;
    for (unsigned mode = 0; mode < 3; ++mode) {
        Batch b{};
        assert(b.begin(map, version));
        std::thread tasks[workers];
        std::mutex lock;
        std::condition_variable cv;
        unsigned arrived = 0, completed = 0;
        for (unsigned i = 0; i < workers; ++i) {
            tasks[i] = std::thread([&, i] {
                WriteTicket t{};
                std::unique_lock<std::mutex> guard(lock);
                const bool ok = b.reserve(first + (mode == 1 && i == 7 ? 0 : i), 1, t);
                if (++arrived == workers) cv.notify_all();
                else cv.wait(guard, [&] { return arrived == workers; });
                if (ok && b.finish(t, !(mode == 2 && i == 3))) ++completed;
            });
        }
        for (auto &task : tasks) task.join();
        if (mode == 0) assert(completed == workers && b.seal(version));
        else assert(completed < workers && !b.seal(version));
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    uint8_t pin[48], bytes[272];
    assert(fread(pin, 1, sizeof(pin), stdin) == sizeof(pin));
    assert(fread(bytes, 1, sizeof(bytes), stdin) == sizeof(bytes) && getchar() == EOF);
    VolumeMap map;
    assert(map.load(bytes, sizeof(bytes), verify, pin));
    if (!strcmp(argv[1], "ranges")) ranges(map);
    else if (!strcmp(argv[1], "capacity")) capacity(map);
    else if (!strcmp(argv[1], "overlap")) overlap(map);
    else if (!strcmp(argv[1], "tickets")) tickets(map);
    else if (!strcmp(argv[1], "state")) state(map);
    else if (!strcmp(argv[1], "threads")) threads(map);
    else return 2;
}
