// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Live identity for a single read-only OPD2513 storage audit. This is an
// additional consistency check. It never grants mount or write authority.
#include "IcelandTransition.h"

namespace iceland_media {
using iceland_volume::Snapshot;

struct Media {
    uint64_t id, provider, container;
    uint32_t dev;
    uint8_t uuid[16];
};

inline bool parseUUID(const char *text, uint8_t (&out)[16]) {
    if (!text) return false;
    uint8_t bytes[16] = {};
    unsigned j = 0;
    for (unsigned i = 0; i < 36; ++i) {
        const char c = text[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
            continue;
        }
        uint8_t digit;
        if (c >= '0' && c <= '9') digit = uint8_t(c-'0');
        else if (c >= 'a' && c <= 'f') digit = uint8_t(c-'a'+10);
        else if (c >= 'A' && c <= 'F') digit = uint8_t(c-'A'+10);
        else return false;
        bytes[j/2] = uint8_t(bytes[j/2]*16 + digit);
        ++j;
    }
    // An ungrouped Preboot/VM volume has a zero group. The caller checks
    // the field semantics separately from the text representation.
    if (text[36]) return false;
    memcpy(out, bytes, 16);
    return true;
}

// Zero-initialized once, never re-used. Serialize begin/request/observe/stop
// under one lock. Run the registry walk outside that lock. The driver passes
// the exact snapshot returned by the successful pre-publication audit.
class Binding {
    enum class State : unsigned { Empty, Pending, Bound, Retired };
    State state_;
    uint64_t provider_;
    Snapshot disk_;
    Media seen_[4];

    bool consistent(const Media (&media)[4]) const {
        for (unsigned i = 0; i < 4; ++i) {
            const auto &m = media[i];
            if (!m.dev || m.dev == UINT32_MAX || !m.id || !m.container ||
                m.id == m.container || m.id == provider_ || m.container == provider_ ||
                m.provider != provider_ || m.container != media[0].container ||
                memcmp(m.uuid, disk_.slots[i].uuid, 16)) return false;
            for (unsigned j = 0; j < i; ++j)
                if (m.dev == media[j].dev || m.id == media[j].id) return false;
            if (state_ == State::Bound && (seen_[i].id != m.id || seen_[i].dev != m.dev ||
                                          seen_[i].container != m.container)) return false;
        }
        return true;
    }

public:
    bool begin(uint64_t provider, const Snapshot &s) {
        if (state_ != State::Empty || !provider || !iceland_volume::transition::shape(s)) return false;
        disk_ = s;
        provider_ = provider;
        state_ = State::Pending;
        return true;
    }

    bool request(uint64_t &provider, Snapshot &s) const {
        if (state_ != State::Pending && state_ != State::Bound) {
            provider = 0;
            s = {};
            return false;
        }
        provider = provider_;
        s = disk_;
        return true;
    }

    bool stop(uint64_t provider) {
        // This trial can publish exactly one disk. If its start is aborted
        // during the audit, a delayed begin must not revive the session.
        if (state_ != State::Empty && provider != provider_) return false;
        state_ = State::Retired;
        return true;
    }

    bool observe(uint64_t provider, const Snapshot &s, bool complete, const Media (&media)[4],
                 uint32_t root, uint32_t target, const char *uuid, uint32_t role) {
        if (state_ != State::Pending && state_ != State::Bound) return false;
        if (provider != provider_ || !iceland_volume::sameSnapshot(s, disk_) ||
            !complete || !consistent(media)) {
            // Allow the initial publication to finish. After first observation
            // even a transient disappearance invalidates all four identities.
            if (state_ == State::Bound) state_ = State::Retired;
            return false;
        }
        if (state_ == State::Pending) {
            for (unsigned i = 0; i < 4; ++i) seen_[i] = media[i];
            state_ = State::Bound;
        }
        uint8_t requested[16];
        if (root != media[0].dev || !parseUUID(uuid, requested)) return false;
        for (unsigned i = 0; i < 4; ++i)
            if (disk_.slots[i].role == role)
                return target == media[i].dev && !memcmp(requested, media[i].uuid, 16);
        return false;
    }
};
} // namespace iceland_media
