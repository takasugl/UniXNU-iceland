// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Included only in the volatile build after the independently pinned reader.
// The device gate serializes descriptor copies and barriers. The storage
// lock also serializes verified role transitions, reads and revocation.
// No registry walk, allocation, or IOMemoryDescriptor call under that lock.
#include "IcelandTrialDisk.h"

namespace {
using iceland_volume::RamTrialDisk;
static RamTrialDisk trialDisk{};
constexpr uint32_t trialLimit = 16384;
constexpr size_t trialBytes = RamTrialDisk::bytesFor(trialLimit);
static bool trialSystem, trialPreboot, trialData;

static size_t trialRun(void *ctx, uint64_t page, uint32_t n, void *out) {
    struct Lower {
        bool read(uint64_t b, uint32_t count, void *dst) {
            return frozenReadLocked(b,count,dst) == 1;
        }
    } lower;
    using Disk = iceland_audit::Disk<Lower>;
    Disk disk(*static_cast<const persist::Overlay *>(ctx),lower);
    return Disk::read(&disk,page,n,out);
}

static bool trialLower(void *ctx, uint64_t page, uint8_t *out) {
    return trialRun(ctx,page,1,out) == 4096;
}

static bool trialAttach(const persist::Overlay &overlay, const iceland_volume::Snapshot &s, void *pool) {
    FrozenHash hash{};
    iceland_audit::Pinned trusted{hash.stream(),iceland_audit_pin};
    iceland_volume::VolumeMap m;
    // The overlay and bitmap are owned by NativeRamBlock. The same lock
    // retires the session in stop() before either can be freed.
    return m.load(iceland_audit_map,frozenMapSize,iceland_audit::Pinned::match,&trusted) &&
           trialDisk.attach(m,s,trialLower,const_cast<persist::Overlay *>(&overlay),pool,trialBytes,trialLimit,trialRun);
}

static bool trialReject() {
    trialDisk.retire();
    return frozen.revoke();
}

// Only an explicit successful verified role query may extend the session.
// Owner, manifest, path resolution and observation never enter this hook.
static bool trialRoleLocked(uint32_t role) {
    if (role == 1) trialSystem = true;
    else if (role == 16 && trialSystem) trialPreboot = true;
    else if (role == 64 && trialPreboot) {
        if (!trialData && !trialDisk.select(0)) return trialReject();
        trialData = true;
    } else if (role == 8 && trialData) {
        if (!trialDisk.allowVM()) return trialReject();
    } else return trialReject();
    return true;
}

static bool trialBound(uint64_t provider) {
    uint64_t live = 0;
    iceland_volume::Snapshot s{};
    return frozen.request(live,s) && live == provider;
}
} // namespace

// Advertise the capability of the disposable disk at media discovery.
// Write requests still have to pass the live, explicit role gates.
extern "C" int iceland_trial_ready(uint64_t provider) {
    iceland_ufs_io_lock();
    const bool ready = trialBound(provider);
    iceland_ufs_io_unlock();
    return ready;
}

extern "C" int iceland_trial_transfer(uint64_t provider, uint64_t sector, uint64_t count,
                                      bool write, void *bytes) {
    iceland_ufs_io_lock();
    const bool ok = trialBound(provider) && (!write || trialData) &&
                    trialDisk.transfer(sector,count,write,bytes) && trialBound(provider);
    if (!ok) trialReject();
    iceland_ufs_io_unlock();
    return ok;
}

extern "C" int iceland_trial_barrier(uint64_t provider) {
    iceland_ufs_io_lock();
    const bool ok = trialBound(provider) && trialDisk.barrier();
    if (!ok) trialReject();
    iceland_ufs_io_unlock();
    return ok;
}
