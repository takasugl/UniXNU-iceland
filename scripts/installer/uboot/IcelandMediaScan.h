// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
// OPD2513, IOService plane. Observation only. No registration, mount, write
// or authorization. Run in a sleepable context without the UFS I/O lock.
#include "IcelandBinding.h"
#include <IOKit/IOBSD.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <sys/param.h>
#include <string.h>

namespace iceland_media {
namespace observed {

// Never use an unretained property or parent outside its registry lock.
struct Ref {
    OSObject *const value;
    explicit Ref(OSObject *p) : value(p) {}
    ~Ref() { if (value) value->release(); }
    Ref(const Ref &) = delete;
    Ref &operator=(const Ref &) = delete;
};

inline bool attached(IOService *s) {
    return s && s->getRegistryEntryID() && s->inPlane(gIOServicePlane) && !s->isInactive();
}

inline bool live(IOService *s) {
    return attached(s) && (s->getState() & kIOServiceRegisteredState);
}

inline IOService *parent(IOService *s, const Ref &candidate) {
    auto *p = OSDynamicCast(IOService, candidate.value);
    return live(p) && p != s && s->isParent(p, gIOServicePlane, true) ? p : nullptr;
}

inline bool uuid(const Ref &prop, uint8_t (&bytes)[16]) {
    auto *s = OSDynamicCast(OSString, prop.value);
    return s && s->getLength() == 36 && s->getCStringNoCopy() &&
           parseUUID(s->getCStringNoCopy(), bytes);
}

inline bool sameUUID(IOService *s, const char *key, const uint8_t *expected) {
    Ref value(s->copyProperty(key));
    uint8_t bytes[16];
    return uuid(value, bytes) && !memcmp(bytes, expected, sizeof(bytes));
}

// Hold the same objects across both observations. Device numbers and text
// identities are insufficient to distinguish a replacement service.
struct Pass {
    Media media[4] = {};
    char names[4][58] = {};
    IOService *volumes[4] = {};
    IOService *route[5] = {};
    IOService *container = nullptr, *provider = nullptr, *backing = nullptr;
    Pass() = default;
    Pass(const Pass &) = delete;
    Pass &operator=(const Pass &) = delete;
    ~Pass() {
        for (auto *s : volumes) if (s) s->release();
        for (auto *s : route) if (s) s->release();
        if (container) container->release();
        if (provider) provider->release();
        if (backing) backing->release();
    }

    bool ancestors(IOService *volume, uint64_t expected, const uint8_t *containerUUID) {
        Ref direct(volume->copyParentEntry(gIOServicePlane));
        IOService *c = parent(volume, direct);
        if (!c || !c->metaCast("AppleAPFSContainer") || (container && container != c) ||
            !sameUUID(c, "UUID", containerUUID)) return false;
        Ref medium(c->copyParentEntry(gIOServicePlane));
        IOService *p = parent(c, medium);
        if (!p || !p->metaCast("AppleAPFSMedia") || !sameUUID(p, "UUID", containerUUID) ||
            (backing && backing != p)) return false;
        if (!backing) {
            backing = p;
            backing->retain();
        }
        // In the unified GPT layout both partition schemes can be active,
        // unregistered children. Only these two exact hops are structural.
        // All actual media and the storage provider must be published.
        const char *const classes[] = {"AppleAPFSContainerScheme", "IOMedia",
                                       "IOGUIDPartitionScheme", "IOMedia", "IOBlockStorageDriver"};
        for (unsigned i = 0; i < 5; ++i) {
            Ref next(p->copyParentEntry(gIOServicePlane));
            auto *up = OSDynamicCast(IOService, next.value);
            const bool scheme = i == 0 || i == 2;
            if (!attached(up) || !up->metaCast(classes[i]) || !p->isParent(up, gIOServicePlane, true) ||
                (scheme ? !!up->metaCast("IOMedia") : !live(up)) ||
                up == backing || up == c || up == volume || up->metaCast("AppleAPFSVolume") ||
                up->metaCast("AppleAPFSMedia") || up->metaCast("AppleAPFSContainer") ||
                (route[i] && up != route[i])) return false;
            for (unsigned j = 0; j < i; ++j) if (up == route[j]) return false;
            if (!route[i]) {
                route[i] = up;
                up->retain();
            }
            p = up;
        }
        Ref last(p->copyParentEntry(gIOServicePlane));
        IOService *up = parent(p, last);
        if (!up || !up->metaCast("NativeRamBlock") || up->getRegistryEntryID() != expected ||
            (provider && provider != up)) return false;
        if (!provider) {
            provider = up;
            provider->retain();
            container = c;
            container->retain();
        }
        return true;
    }

    bool add(IOService *s, uint64_t expected, const iceland_volume::Snapshot &wanted,
             unsigned slot, uint32_t dev, const uint8_t *identity) {
        static constexpr unsigned roles[4] = {1, 64, 16, 8};
        static constexpr uint8_t empty[16] = {};
        Ref name(s->copyProperty(kIOBSDNameKey)), role(s->copyProperty("RoleValue"));
        auto *text = OSDynamicCast(OSString, name.value);
        auto *number = OSDynamicCast(OSNumber, role.value);
        if (!dev || volumes[slot] || !s->metaCast("AppleAPFSVolume") || !text ||
            !text->getLength() || text->getLength() >= sizeof(names[slot]) ||
            !text->getCStringNoCopy() || strlen(text->getCStringNoCopy()) != text->getLength() ||
            strchr(text->getCStringNoCopy(), '/') || !number || number->unsigned64BitValue() != roles[slot] ||
            wanted.slots[slot].role != roles[slot] ||
            memcmp(wanted.slots[slot].group, slot < 2 ? wanted.slots[1].uuid : empty, 16) ||
            !sameUUID(s, "VolGroupUUID", slot < 2 ? wanted.slots[1].uuid : empty) ||
            !ancestors(s, expected, wanted.container)) return false;
        auto &m = media[slot];
        m.id = s->getRegistryEntryID();
        m.provider = provider->getRegistryEntryID();
        m.container = container->getRegistryEntryID();
        if (m.id == m.provider || m.id == m.container || m.provider == m.container) return false;
        m.dev = dev;
        memcpy(m.uuid, identity, sizeof(m.uuid));
        memcpy(names[slot], text->getCStringNoCopy(), text->getLength()+1);
        for (unsigned j = 0; j < 4; ++j)
            if (volumes[j] && (media[j].id == m.id || !strcmp(names[j], names[slot]))) return false;
        volumes[slot] = s;
        s->retain();
        return true;
    }

    bool collect(uint64_t expected, const iceland_volume::Snapshot &wanted) {
        Ref query(IOService::serviceMatching("IOMedia"));
        if (!query.value) return false;
        Ref matches(IOService::getMatchingServices(static_cast<OSDictionary *>(query.value)));
        auto *iter = static_cast<OSIterator *>(matches.value);
        if (!iter) return false;
        uint32_t devices[128];
        unsigned count = 0;
        IOService *publishedBacking = nullptr;
        while (auto *entry = iter->getNextObject()) {
            auto *s = OSDynamicCast(IOService, entry);
            if (!live(s) || !s->metaCast("IOMedia")) return false;
            Ref identifier(s->copyProperty("UUID"));
            uint8_t identity[16] = {};
            unsigned slot = 4;
            if (identifier.value) {
                if (!uuid(identifier, identity) || iceland_volume::checkpoint::empty(identity, 16)) return false;
                if (!memcmp(identity, wanted.container, 16)) {
                    if (publishedBacking || !s->metaCast("AppleAPFSMedia")) return false;
                    publishedBacking = s;
                }
                for (unsigned i = 0; i < 4; ++i)
                    if (!memcmp(identity, wanted.slots[i].uuid, 16)) slot = i;
            }
            if (slot == 4 && s->metaCast("AppleAPFSVolume")) {
                // A fifth volume in this container invalidates the observation.
                Ref direct(s->copyParentEntry(gIOServicePlane));
                IOService *p = parent(s, direct);
                if (!p || !identifier.value || !p->metaCast("AppleAPFSContainer")) return false;
                Ref key(p->copyProperty("UUID"));
                uint8_t other[16];
                if (!uuid(key, other) || iceland_volume::checkpoint::empty(other, 16) ||
                    !memcmp(other, wanted.container, 16)) return false;
            }
            Ref majorProp(s->copyProperty(kIOBSDMajorKey)), minorProp(s->copyProperty(kIOBSDMinorKey));
            if (slot == 4 && !majorProp.value && !minorProp.value) continue;
            auto *hi = OSDynamicCast(OSNumber, majorProp.value);
            auto *lo = OSDynamicCast(OSNumber, minorProp.value);
            if (!hi || !lo || hi->unsigned64BitValue() > 255 || lo->unsigned64BitValue() > 0xffffff ||
                count == sizeof(devices)/sizeof(*devices)) return false;
            const auto dev = static_cast<uint32_t>(makedev(hi->unsigned32BitValue(), lo->unsigned32BitValue()));
            if (dev == static_cast<uint32_t>(NODEV)) return false;
            for (unsigned i = 0; i < count; ++i) if (devices[i] == dev) return false;
            devices[count++] = dev;
            if (slot != 4 && !add(s, expected, wanted, slot, dev, identity)) return false;
        }
        return iter->isValid() && live(container) && live(provider) && live(backing) &&
               backing == publishedBacking &&
               live(volumes[0]) && live(volumes[1]) && live(volumes[2]) && live(volumes[3]);
    }
};
} // namespace observed

// The registry generation covers topology but not property mutations. Re-read
// all inputs and require identical identities. This is a momentary observation:
// the caller must independently guard revocation, provider lifetime and storage
// checkpoint changes. Never cache this result as permission to access a volume.
inline bool scan(uint64_t expectedProvider, const iceland_volume::Snapshot &wanted, Media (&out)[4],
                 char (*names)[58] = nullptr) {
    for (auto &item : out) item = {};
    if (names) memset(names, 0, 4*sizeof(*names));
    if (!expectedProvider || iceland_volume::checkpoint::empty(wanted.container, 16)) return false;
    const auto generation = IORegistryEntry::getGenerationCount();
    observed::Pass a, b;
    if (!a.collect(expectedProvider, wanted) || !b.collect(expectedProvider, wanted) ||
        a.provider != b.provider || a.container != b.container || a.backing != b.backing) return false;
    for (unsigned i = 0; i < 5; ++i)
        if (a.route[i] != b.route[i] || !observed::attached(b.route[i])) return false;
    for (unsigned i = 0; i < 4; ++i)
        if (a.volumes[i] != b.volumes[i] || a.media[i].id != b.media[i].id ||
            a.media[i].dev != b.media[i].dev || a.media[i].container != b.media[i].container ||
            a.media[i].provider != b.media[i].provider || strcmp(a.names[i], b.names[i]) ||
            memcmp(a.media[i].uuid, b.media[i].uuid, 16)) return false;
    if (generation != IORegistryEntry::getGenerationCount()) return false;
    for (unsigned i = 0; i < 4; ++i) {
        out[i] = b.media[i];
        if (names) memcpy(names[i], b.names[i], sizeof(*names));
    }
    return true;
}
} // namespace iceland_media
