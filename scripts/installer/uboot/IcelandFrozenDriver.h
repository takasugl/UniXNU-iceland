// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// Included only by the signed immutable trial. Independently verified
// build inputs are compiled into the read-only driver. No write channel.
#include "IcelandFrozenSession.h"
#include "PrivateFrozen.h"

namespace {
static iceland_frozen::Session frozen = {};

struct FrozenHash {
    SHA384_CTX state;
    iceland_volume::Sha384Stream stream() {
        return {&state,
            [](void *p) { SHA384_Init(static_cast<SHA384_CTX *>(p)); return true; },
            [](void *p, const uint8_t *bytes, size_t n) {
                SHA384_Update(static_cast<SHA384_CTX *>(p), bytes, n);
                return true;
            },
            [](void *p, uint8_t *dst) { SHA384_Final(dst, static_cast<SHA384_CTX *>(p)); return true; }};
    }
};

static bool frozenOpen() {
    FrozenHash hash{};
    iceland_ufs_io_lock();
    const bool ok = frozen.open(frozenTable, frozenSize, frozenDigest, iceland_audit_pin,
                                frozenContainer, frozenGeneration, frozenXid, hash.stream());
    iceland_ufs_io_unlock();
    return ok;
}

static int frozenRead(uint64_t block, uint32_t count, void *dst) {
    struct Input {
        bool read(uint64_t at, uint32_t n, void *out) {
            return n && n <= 28 && at < iceland_system::kBlocks &&
                   n <= iceland_system::kBlocks-at && !opd_ufs_unixnu_read(at, n, out);
        }
    } io;
    FrozenHash hash{};
    iceland_ufs_io_lock();
    const bool ok = dst && g_system.permits(block, count, false) &&
                    frozen.read(io, block, count, dst, frozenScratch, hash.stream()) &&
                    (block || g_system.header(dst));
    if (!ok) frozen.revoke();
    iceland_ufs_io_unlock();
    return ok ? 1 : 0;
}

static void frozenRejectWrite() {
    iceland_ufs_io_lock();
    frozen.revoke();
    iceland_ufs_io_unlock();
}

enum class Request { Role, Owner, Manifest, Resolve };

// Select a single live volume from a fresh registry walk, then enforce the
// independent verified-read session while holding the same lock as stop().
static int frozenQuery(Request kind, dev_t root, dev_t target, const char *uuid, uint32_t role,
                       uint8_t *digest = nullptr, dev_t *device = nullptr,
                       char *path = nullptr, size_t capacity = 0) {
    using namespace iceland_media;
    if (digest) memset(digest, 0, 48);
    if (device) *device = NODEV;
    if (path && capacity) *path = 0;
    uint8_t wanted[16]{};
    if (kind != Request::Owner && !parseUUID(uuid, wanted)) return 0;
    if (kind == Request::Manifest && !digest) return 0;
    if (kind == Request::Resolve && (!device || !path || capacity < 7)) return 0;
    if (kind == Request::Role && (root == NODEV || target == NODEV)) return 0;
    uint64_t provider;
    Snapshot s{};
    iceland_ufs_io_lock();
    const bool ready = frozen.request(provider, s);
    iceland_ufs_io_unlock();
    if (!ready) return 0;
    Media m[4]{};
    char names[4][58]{};
    const bool complete = scan(provider, s, m, names);
    unsigned slot = 4;
    if (complete) {
        for (unsigned i=0; i<4; ++i) {
            if (kind == Request::Resolve ? !memcmp(wanted, s.slots[i].uuid, 16) :
                m[i].dev == static_cast<uint32_t>(target)) slot = i;
        }
    }
    iceland_ufs_io_lock();
    if (!complete) {
        // Initial discovery may still be pending. After the first binding
        // a disappearing media set always invalidates the entire session.
        frozen.check(provider, s, false, m, 0, 0, nullptr, 0);
        iceland_ufs_io_unlock();
        return 0;
    }
    bool ok = false;
    if (slot < 4) {
        const auto &v = s.slots[slot];
        const bool immutable = slot == 0 || slot == 2;
        char text[37]{};
        if (kind == Request::Owner) {
            static constexpr char digits[] = "0123456789ABCDEF";
            unsigned p = 0;
            for (unsigned i=0; i<16; ++i) {
                if (i == 4 || i == 6 || i == 8 || i == 10) text[p++] = '-';
                text[p++] = digits[v.uuid[i] >> 4];
                text[p++] = digits[v.uuid[i] & 15];
            }
            uuid = text;
        }
        if (kind != Request::Role) {
            root = static_cast<dev_t>(m[0].dev);
            role = v.role;
        }
        ok = frozen.check(provider, s, true, m, static_cast<uint32_t>(root), m[slot].dev, uuid, role,
                          kind == Request::Role, kind == Request::Owner) &&
             (immutable || kind == Request::Role || kind == Request::Resolve);
        if (ok && kind == Request::Manifest) {
            // Per-volume measurement of both verified inputs, bound to
            // the role and volume UUID. Never issue one for Data or VM.
            FrozenHash hash{};
            auto h = hash.stream();
            static const uint8_t domain[] = "OPD2513.FrozenVolume.v1";
            const uint8_t tag = uint8_t(v.role);
            ok = h.begin(h.ctx) && h.update(h.ctx, domain, sizeof(domain)) &&
                 h.update(h.ctx, &tag, 1) && h.update(h.ctx, v.uuid, 16) &&
                 h.update(h.ctx, iceland_audit_pin, 48) && h.update(h.ctx, frozenDigest, 48) &&
                 h.finish(h.ctx, digest);
        }
        if (ok && kind == Request::Resolve) {
            const size_t len = strlen(names[slot]);
            ok = len && len+6 <= capacity && strcmp(names[slot], ".") && strcmp(names[slot], "..");
            if (ok) {
                memcpy(path, "/dev/", 5);
                memcpy(path+5, names[slot], len+1);
                *device = static_cast<dev_t>(m[slot].dev);
            }
        }
    } else {
        // A device number or UUID can disappear in a complete registry
        // scan. Still retire any previously bound identity that changed.
        frozen.check(provider, s, true, m, 0, 0, nullptr, 0, false);
    }
    iceland_ufs_io_unlock();
    return ok ? 1 : 0;
}
} // namespace

extern "C" int iceland_verified_apfs_role(dev_t root, dev_t device, const char *uuid, uint32_t role)
{
    return frozenQuery(Request::Role, root, device, uuid, role);
}
extern "C" int native_verified_block_root_authorized(dev_t device)
{
    return frozenQuery(Request::Owner, NODEV, device, nullptr, 0);
}
extern "C" int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48])
{
    return frozenQuery(Request::Manifest, NODEV, device, uuid, 0, digest);
}
extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size)
{
    return frozenQuery(Request::Resolve, NODEV, NODEV, uuid, 0, nullptr, device, path, size);
}
