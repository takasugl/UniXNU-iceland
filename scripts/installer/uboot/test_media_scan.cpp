// SPDX-License-Identifier: BSD-2-Clause-Patent
// In-memory IOService plane. No XNU calls, mock access decisions or real data.
#include <cassert>
#ifdef NDEBUG
#error "Registry tests require assertions"
#endif
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#define OSDynamicCast(T, p) dynamic_cast<T *>(p)
#undef makedev
#define makedev(hi, lo) (((hi) << 24) | (lo))
#undef NODEV
#define NODEV (-1)
constexpr int gIOServicePlane = 1, kIOServiceRegisteredState = 2;
constexpr char kIOBSDNameKey[] = "name", kIOBSDMajorKey[] = "major", kIOBSDMinorKey[] = "minor";
struct OSObject {
    unsigned refs = 0;
    virtual ~OSObject() { assert(!refs); }
    void retain() { ++refs; }
    void release() { assert(refs); --refs; }
};
struct OSString : OSObject {
    std::string text;
    size_t getLength() const { return text.size(); }
    const char *getCStringNoCopy() const { return text.c_str(); }
};
struct OSNumber : OSObject {
    uint64_t n = 0;
    uint64_t unsigned64BitValue() const { return n; }
    uint32_t unsigned32BitValue() const { return static_cast<uint32_t>(n); }
};
struct OSDictionary : OSObject {};
struct OSIterator : OSObject {
    std::vector<OSObject *> entries;
    bool valid = true;
    size_t next = 0;
    OSObject *getNextObject() { return next < entries.size() ? entries[next++] : nullptr; }
    bool isValid() const { return valid; }
};
struct IORegistryEntry : OSObject {
    static inline int generation = 0;
    static int getGenerationCount() { return generation; }
};
struct IOService : IORegistryEntry {
    static inline unsigned calls = 0;
    static inline OSIterator iter;
    static inline OSDictionary dict;
    static inline void (*change)() = nullptr;
    static OSDictionary *serviceMatching(const char *key) {
        assert(!strcmp(key, "IOMedia"));
        dict.retain();
        return &dict;
    }
    static OSIterator *getMatchingServices(OSDictionary *) {
        if (++calls == 2 && change) change();
        iter.next = 0;
        iter.retain();
        return &iter;
    }
    IOService *up = nullptr;
    std::string type;
    bool active = true, single = true, published = true;
    uint64_t id = 0;
    OSString identity, name, group;
    OSNumber role, hi, lo;
    bool metaCast(const char *key) const {
        return type == key || (!strcmp(key, "IOMedia") &&
              (type == "AppleAPFSVolume" || type == "AppleAPFSMedia"));
    }
    bool isInactive() const { return !active; }
    bool inPlane(int plane) const { return plane == gIOServicePlane; }
    unsigned getState() const { return published ? kIOServiceRegisteredState : 0; }
    uint64_t getRegistryEntryID() const { return id; }
    bool isParent(IOService *p, int, bool only) const { return up == p && (!only || single); }
    IORegistryEntry *copyParentEntry(int) { if (up) up->retain(); return up; }
    OSObject *copyProperty(const std::string &key) {
        OSObject *obj = nullptr;
        if (key == "UUID") obj = &identity;
        if (key == "RoleValue") obj = &role;
        if (key == "VolGroupUUID") obj = &group;
        if (key == kIOBSDNameKey) obj = &name;
        if (key == kIOBSDMajorKey) obj = &hi;
        if (key == kIOBSDMinorKey) obj = &lo;
        if (obj) obj->retain();
        return obj;
    }
};
#include "IcelandMediaScan.h"

using namespace iceland_media;
static IOService ram, scheme, medium, container, volumes[4], clone, replacement;
static IOService partition, gpt, whole, blockDriver;
static Snapshot wanted{};

static void fixture() {
    IOService::calls = 0;
    IOService::change = nullptr;
    IOService::iter.entries.clear();
    IOService::iter.valid = true;
    ram = {}; scheme = {}; medium = {}; container = {};
    ram.type = "NativeRamBlock"; ram.id = 20;
    blockDriver = {}; whole = {}; gpt = {}; partition = {};
    blockDriver.type = "IOBlockStorageDriver"; blockDriver.id = 24; blockDriver.up = &ram;
    whole.type = "IOMedia"; whole.id = 25; whole.up = &blockDriver;
    gpt.type = "IOGUIDPartitionScheme"; gpt.id = 26; gpt.up = &whole;
    partition.type = "IOMedia"; partition.id = 27; partition.up = &gpt;
    scheme.type = "AppleAPFSContainerScheme"; scheme.id = 21; scheme.up = &partition;
    // Active partition parsers need not register as published services.
    scheme.published = gpt.published = false;
    medium.type = "AppleAPFSMedia"; medium.id = 22; medium.up = &scheme;
    container.type = "AppleAPFSContainer"; container.id = 23; container.up = &medium;
    const std::string prefix = "00000000-0000-0000-0000-00000000000";
    medium.identity.text = container.identity.text = prefix + "9";
    assert(parseUUID(container.identity.text.c_str(), wanted.container));
    constexpr unsigned roles[] = {1, 64, 16, 8};
    for (unsigned i = 0; i < 4; ++i) {
        auto &v = volumes[i];
        v = {};
        v.type = "AppleAPFSVolume"; v.id = 40+i; v.up = &container;
        v.name.text = "disk1s" + std::to_string(i+1);
        v.hi.n = 1; v.lo.n = i;
        v.identity.text = prefix + std::to_string(i+1);
        v.group.text = prefix + (i < 2 ? "2" : "0");
        v.role.n = wanted.slots[i].role = roles[i];
        assert(parseUUID(v.identity.text.c_str(), wanted.slots[i].uuid));
        assert(parseUUID(v.group.text.c_str(), wanted.slots[i].group));
        IOService::iter.entries.push_back(&v);
    }
    medium.hi.n = 1; medium.lo.n = 8;
    IOService::iter.entries.push_back(&medium);
}

static void check(bool expected) {
    Media out[4]{};
    out[0].id = 99;
    assert(scan(20, wanted, out) == expected);
    for (unsigned i = 0; i < 4; ++i) {
        assert(out[i].id == (expected ? 40u+i : 0));
        assert(out[i].provider == (expected ? 20 : 0));
        assert(out[i].container == (expected ? 23 : 0));
        assert(out[i].dev == (expected ? (1u << 24)+i : 0));
        assert(!volumes[i].refs && !volumes[i].identity.refs && !volumes[i].group.refs);
    }
    assert(!ram.refs && !scheme.refs && !medium.refs && !container.refs && !clone.refs && !replacement.refs);
    assert(!whole.refs && !partition.refs && !gpt.refs && !blockDriver.refs);
}

int main() {
    fixture(); check(true); assert(IOService::calls == 2);
    fixture(); scheme.published = gpt.published = true; check(true);
    fixture(); scheme.active = false; check(false);
    fixture(); gpt.active = false; check(false);
    fixture(); scheme.id = 0; check(false);
    fixture(); gpt.single = false; check(false);
    fixture(); gpt.up = &partition; check(false);
    fixture(); scheme.up = &ram; check(false);
    fixture(); gpt.type = "OtherScheme"; check(false);
    fixture(); scheme.type = "OtherScheme"; check(false);
    for (auto *node : {&container, &medium, &partition, &whole, &blockDriver, &ram}) {
        fixture(); node->published = false; check(false);
    }
    fixture(); replacement = gpt;
    IOService::change = [] { partition.up = &replacement; }; check(false);
    fixture(); IOService::change = [] { gpt.active = false; }; check(false);
    fixture(); ram.id = 42; check(false);
    fixture(); medium.identity.text = volumes[2].identity.text; check(false);
    fixture(); container.active = false; check(false);
    fixture(); container.single = false; check(false);
    fixture(); volumes[0].published = false; check(false);
    fixture(); volumes[1].lo.n = 2; check(false);
    fixture(); volumes[2].role.n = 8; check(false);
    fixture(); volumes[1].group.text = volumes[2].group.text; check(false);
    fixture(); volumes[3].hi.n = 256; check(false);
    fixture(); volumes[3].name.text.clear(); check(false);
    fixture(); IOService::iter.valid = false; check(false);
    fixture(); clone = container; volumes[3].up = &clone; check(false);
    fixture(); IOService::iter.entries.pop_back(); check(false);
    fixture(); clone = medium; clone.id = 52; clone.lo.n = 9;
    IOService::iter.entries.push_back(&clone); check(false);
    fixture(); clone = volumes[0]; clone.id = 51; clone.lo.n = 5;
    IOService::iter.entries.push_back(&clone); check(false);
    fixture(); IOService::change = [] { ram.active = false; }; check(false);
    fixture(); IOService::change = [] { ++IORegistryEntry::generation; }; check(false);
    fixture(); IOService::change = [] { volumes[1].lo.n = 7; }; check(false);
    fixture(); replacement = volumes[3];
    IOService::change = [] { IOService::iter.entries[3] = &replacement; }; check(false);
}
