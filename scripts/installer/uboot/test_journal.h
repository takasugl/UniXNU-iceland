// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Host-only replay faults. Borrow the immutable images from test_crash.h
// and keep only a byte of simulated storage state per record.
namespace crash_lab {
namespace journal_test {
enum class Fault { None, Stale, Pin, Foreign, Short, Sync, Drop, Late };

struct Memory {
    const std::vector<Record> &rows;
    Fault fault;
    unsigned stage;
    std::vector<uint8_t> written;
    size_t reads = 0, writes[3]{};
    unsigned syncs = 0;
    bool injected = false;

    size_t index(uint64_t b) const {
        const auto *r = find(rows.data(), rows.size(), b);
        assert(r);
        return size_t(r-rows.data());
    }

    bool read(uint64_t b, uint8_t *out) {
        const size_t i = index(b);
        const auto &r = rows[i];
        ++reads;
        const auto *data = written[i] ? r.newPage : r.oldPage;
        const bool last = i+1 == rows.size() && reads == rows.size();
        if (fault == Fault::Short && last) {
            memcpy(out, data, kPage-1);
            injected = true;
            return false;
        }
        memcpy(out, data, kPage);
        // Simulate the final sync clobbering an already verified payload.
        if ((fault == Fault::Foreign && last) ||
            (fault == Fault::Late && syncs == 3 && phase(r) == Phase::Payload)) {
            out[0] = uint8_t(r.oldPage[0]+1);
            if (out[0] == r.newPage[0]) ++out[0];
            injected = true;
        }
        return true;
    }

    bool write(uint64_t b, const uint8_t *p, Phase step) {
        const size_t i = index(b);
        const auto &r = rows[i];
        assert(reads >= rows.size() && syncs < 3 && unsigned(step) == syncs &&
               step == phase(r) && !written[i] &&
               !memcmp(p, r.newPage, kPage) && memcmp(p, r.oldPage, kPage));
        ++writes[syncs];
        if (fault == Fault::Drop && stage == syncs && !injected) injected = true;
        else written[i] = 1;
        return true;
    }

    bool sync(Phase step) {
        assert(syncs < 3 && unsigned(step) == syncs);
        ++syncs;
        if (fault != Fault::Sync || unsigned(step) != stage) return true;
        injected = true;
        return false;
    }
};

inline void descriptors(const Trial &t) {
    namespace cp = iceland_volume::checkpoint;
    auto get = [&](uint64_t page) -> const Record & {
        const auto *r = find(t.records.data(), t.records.size(), kPayload+kMain+page);
        assert(r);
        return *r;
    };
    // Keep the primary and both ring entries in physical order even on wrap.
    std::vector<Record> rows(4);
    rows[1] = get(0);
    const auto slot = cp::u32(rows[1].newPage+136);
    const unsigned table = slot+1 == cp::descriptors ? 3 : 2, copy = 5-table;
    rows[table] = get(cp::desc+slot);
    rows[copy] = get(cp::desc+(slot+1)%cp::descriptors);
    auto seals = [&](size_t start, size_t count) {
        Hash h;
        Marker result{};
        return seal(t.before, t.after, t.pin, t.map, rows.data()+start, count, h.stream(), result);
    };
    assert(seals(1, 3));
    assert(!seals(1, 1) && !seals(1, 2));
    for (auto i : {table, copy}) {
        rows[i].newPage[0] ^= 1;
        assert(!seals(1, 3));
        rows[i].newPage[0] ^= 1;
    }

    // A legal allocation bit may not expose an unrecorded physical page.
    const uint64_t page = kMain+cp::desc+(slot+2)%cp::descriptors;
    auto &bitmap = rows[0];
    put(bitmap.address, 1+page/(kPage*8));
    bitmap.newPage[(page/8)%kPage] = uint8_t(1u << (page%8));
    assert(t.map.permitsBitmapChange(block(bitmap)-1, bitmap.oldPage, bitmap.newPage, kPage));
    assert(!allowed(t.map, rows.data(), rows.size()) && !seals(0, 4));
}
} // namespace journal_test

inline void faults(const Trial &trial) {
    using namespace journal_test;
    descriptors(trial);
    const auto &rows = trial.records;
    size_t changed[3]{};
    for (const auto &r : rows)
        if (memcmp(r.oldPage, r.newPage, kPage)) ++changed[unsigned(phase(r))];

    auto run = [&](Fault fault, unsigned stage = 0) {
        Memory io{rows, fault, stage, std::vector<uint8_t>(rows.size())};
        Marker external = trial.receipt, scratch{};
        uint8_t pin[48];
        memcpy(pin, trial.pin, sizeof(pin));
        if (fault == Fault::Stale) put(external.bytes+80, trial.before.xid);
        if (fault == Fault::Pin) pin[0] ^= 1;
        Hash hash;
        const bool ok = replay(io, trial.before, trial.after, pin, trial.map, rows.data(),
                               rows.size(), hash.stream(), external, trial.receipt, scratch);
        assert(ok == (fault == Fault::None));
        unsigned flushed = 3;
        if (fault == Fault::Pin || fault == Fault::Stale) {
            assert(!io.reads);
            flushed = 0;
        } else {
            assert(fault == Fault::None || io.injected);
            if (fault == Fault::Short || fault == Fault::Foreign) {
                assert(io.reads == rows.size());
                flushed = 0;
            } else if (fault == Fault::Sync || fault == Fault::Drop) flushed = stage+1;
        }
        assert(io.syncs == flushed);
        for (unsigned i = 0; i < 3; ++i) assert(io.writes[i] == (i < flushed ? changed[i] : 0));
    };
    for (auto f : {Fault::None, Fault::Stale, Fault::Pin, Fault::Foreign, Fault::Short, Fault::Late})
        run(f);
    for (unsigned i = 0; i < 3; ++i) {
        run(Fault::Sync, i);
        if (changed[i]) run(Fault::Drop, i);
    }
}
} // namespace crash_lab
