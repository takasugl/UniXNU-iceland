// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// One immutable store, for the separately signed, read-only trial only.
// Serialize all calls including raw reads. Never wait on IOKit under this
// lock. A failed read, stale observation or attempted write retires the
// session before releasing the lock. No in-place restart or writable state.
#include "IcelandBinding.h"
#include "IcelandFrozenStore.h"

namespace iceland_frozen {
class Session {
    enum class State : uint8_t { Empty, Auditing, Published, Root, Retired };
    State state_;
    Store store_;
    iceland_media::Binding binding_;
    uint64_t xid_;
    void *scratch_;
    uint64_t retained_;
    uint8_t container_[16];

public:
    using Snapshot = iceland_volume::Snapshot;
    using Media = iceland_media::Media;
    using Stream = iceland_volume::Sha384Stream;
    Session() = default;
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    bool revoke() {
        scratch_ = nullptr;
        state_ = State::Retired;
        return false;
    }

    // Both independent pins and the scope must come from the trusted
    // build, never from a mounted volume or a signature's own metadata.
    bool open(const uint8_t *table, size_t bytes, const uint8_t (&digest)[48],
              const uint8_t (&map)[48], const uint8_t (&container)[16],
              uint64_t generation, uint64_t xid, const Stream &sha) {
        if (state_ != State::Empty ||
            !store_.load(table, bytes, digest, map, container, generation, xid, sha)) return revoke();
        xid_ = xid;
        memcpy(container_, container, sizeof(container_));
        state_ = State::Auditing;
        return true;
    }

    template<class IO>
    bool read(IO &io, uint64_t block, uint32_t count, void *dst, void *scratch, const Stream &sha) {
        scratch_ = nullptr;
        if (state_ == State::Empty || state_ == State::Retired ||
            !store_.read(io, block, count, dst, scratch, sha)) return revoke();
        return true;
    }

    // Serialized, private scratch for this session only. Changing buffers
    // or using the ordinary reader invalidates the retained chunk.
    template<class IO>
    bool readIndexed(IO &io, uint64_t block, uint32_t count, void *dst, void *scratch, const Stream &sha) {
        if (state_ == State::Empty || state_ == State::Retired || !scratch) return revoke();
        if (scratch_ != scratch) retained_ = UINT64_MAX;
        scratch_ = scratch;
        if (!store_.readChunks(io, block, count, dst, scratch, sha, &retained_)) return revoke();
        return true;
    }

    // The caller must enforce its build profile: full audit, or an
    // indexed RAM trial with a build-time full audit and live checkpoint.
    // Both require verified physical reads throughout the session.
    bool publish(uint64_t provider, const Snapshot &s) {
        if (state_ != State::Auditing || xid_ != s.xid || memcmp(container_, s.container, 16) ||
            !binding_.begin(provider, s)) return revoke();
        state_ = State::Published;
        return true;
    }

    bool request(uint64_t &provider, Snapshot &s) const {
        provider = 0;
        s = {};
        return (state_ == State::Root || state_ == State::Published) && binding_.request(provider,s);
    }

    // Both registry walks share the same binding. Losing a bound device
    // on the first walk must also revoke reads if XNU skips the second.
    bool observe(uint64_t provider, const Snapshot &s, bool complete, const Media (&media)[4],
                 uint32_t root, uint32_t target, const char *uuid, uint32_t role) {
        Snapshot current{};
        uint64_t active;
        if (!request(active,current)) return false;
        if (active != provider || !iceland_volume::sameSnapshot(s,current)) return revoke();
        if (!binding_.observe(provider,s,complete,media,root,target,uuid,role)) {
            if (!binding_.request(active,current)) revoke();
            return false;
        }
        return true;
    }

    // Observation alone never advances the root decision.
    bool check(uint64_t provider, const Snapshot &s, bool complete, const Media (&media)[4],
               uint32_t root, uint32_t target, const char *uuid, uint32_t role,
               bool explicitRole = true, bool earlyOwner = false) {
        if (!observe(provider,s,complete,media,root,target,uuid,role)) return false;
        if (role == 1 && explicitRole) state_ = State::Root;
        return state_ == State::Root || (role == 1 && earlyOwner);
    }
};
} // namespace iceland_frozen
