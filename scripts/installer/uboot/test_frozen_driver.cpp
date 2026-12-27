// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only exercise of the actual driver entry points. The simulated device
// exposes only sparse synthetic pages. No service, device or file is opened.
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/types.h>
#include <vector>
#include "test_sha384.h"
#include "IcelandBootAudit.h"
#include "IcelandFrozenSession.h"
#ifdef NDEBUG
#error "Frozen driver tests require assertions"
#endif
#undef NODEV
#define NODEV static_cast<dev_t>(-1)

namespace {
constexpr uint64_t providerID = 0x100000003ULL;
constexpr dev_t rootDevice = 0x01000010;
constexpr unsigned roles[4] = {1, 64, 16, 8};
constexpr size_t page = 4096;
struct Block { uint64_t number; uint8_t bytes[page]; };
static std::vector<Block> pages;
static std::vector<uint8_t> mapping;
static char ids[4][37];
static uint8_t manifests[4][48];
static iceland_system::Window g_system{};
static uint8_t frozenScratch[32*4096];
static iceland_volume::Snapshot snapshot{};
static iceland_media::Media registry[4]{};
static const char *names[4] = {"disk1s1", "disk1s2", "disk1s3", "disk1s4"};
static unsigned scans, transfers;
static bool held, complete, stopDuringScan, ioError;
static uint64_t corrupt = UINT64_MAX;

static void iceland_ufs_io_lock() { assert(!held); held = true; }
static void iceland_ufs_io_unlock() { assert(held); held = false; }
using SHA384_CTX = Hash;
static void SHA384_Init(Hash *h) { assert(held && Hash::begin(h)); }
static void SHA384_Update(Hash *h, const uint8_t *p, size_t n) { assert(held && Hash::update(h, p, n)); }
static void SHA384_Final(uint8_t *dst, Hash *h) { assert(held && Hash::finish(h, dst)); }

static int opd_ufs_unixnu_read(uint64_t at, uint32_t count, void *dst) {
    assert(held && dst && count && count <= 28 && at < iceland_system::kBlocks);
    assert(count <= iceland_system::kBlocks-at);
    ++transfers;
    if (ioError) return -1;
    auto *out = static_cast<uint8_t *>(dst);
    memset(out, 0, count*page);
    for (const auto &b : pages)
        if (at <= b.number && b.number < at+count)
            memcpy(out + (b.number-at)*page, b.bytes, page);
    if (at <= corrupt && corrupt < at+count) out[(corrupt-at)*page+9] ^= 1;
    return 0;
}
} // namespace

namespace iceland_media {
static bool scan(uint64_t, const Snapshot &, Media (&)[4], char (*)[58]);
}
#include "IcelandFrozenDriver.h"

namespace iceland_media {
static bool scan(uint64_t provider, const Snapshot &s, Media (&out)[4], char (*bsd)[58]) {
    assert(!held && provider == providerID && iceland_volume::sameSnapshot(s,snapshot));
    ++scans;
    if (!complete) return false;
    for (unsigned i=0; i<4; ++i) {
        out[i] = registry[i];
        assert(strlen(names[i]) < 58);
        strcpy(bsd[i], names[i]);
    }
    if (stopDuringScan) {
        iceland_ufs_io_lock();
        frozen.revoke();
        iceland_ufs_io_unlock();
    }
    return true;
}
} // namespace iceland_media

namespace {
static void input() {
    uint32_t size, count;
    assert(fread(&size, 4, 1, stdin) && fread(&count, 4, 1, stdin));
    assert(size == 272 && count && count < 128);
    mapping.resize(size);
    pages.resize(count);
    assert(fread(mapping.data(), 1, size, stdin) == size);
    for (auto &b : pages) {
        assert(fread(&b.number, 8, 1, stdin) && fread(b.bytes, page, 1, stdin));
        assert(b.number < iceland_system::kBlocks);
    }
    for (unsigned i=0; i<4; ++i) {
        assert(fread(ids[i], 37, 1, stdin) && !ids[i][36]);
        assert(fread(manifests[i], 48, 1, stdin));
    }
    assert(getchar() == EOF && !ferror(stdin));
}

static int role(unsigned i) {
    return iceland_verified_apfs_role(rootDevice, rootDevice+i, ids[i], roles[i]);
}

static void manifest(unsigned i, bool accept, const char *uuid) {
    uint8_t result[48];
    memset(result, 0xab, sizeof(result));
    assert(native_verified_block_manifest_sha384(rootDevice+i, uuid, result) == int(accept));
    if (accept) assert(!memcmp(result, manifests[i], sizeof(result)));
    else assert(iceland_system::zeros(result, sizeof(result)));
}

static void resolve(unsigned i, bool accept, const char *uuid, size_t capacity=64) {
    dev_t device = rootDevice+8;
    char path[64];
    memset(path, 0xab, sizeof(path));
    assert(native_verified_block_volume_device(uuid, &device, path, capacity) == int(accept));
    if (accept) {
        assert(device == rootDevice+dev_t(i) && !strncmp(path, "/dev/", 5) && !strcmp(path+5, names[i]));
    } else {
        assert(device == NODEV && !*path);
    }
    if (capacity < sizeof(path)) assert(static_cast<unsigned char>(path[capacity]) == 0xab);
}

struct Reader {
    bool read(uint64_t b, uint32_t n, void *dst) {
        assert(!held);
        return frozenRead(b,n,dst) == 1;
    }
    bool write(uint64_t, uint32_t, const void *) { abort(); }
    bool sync() { abort(); }
};

static void publish() {
    using namespace iceland_system;
    assert(!native_verified_block_root_authorized(rootDevice));
    assert(g_system.open(kFirst,kLast,kBlocks,kPages*page,kIdentity));
    assert(frozenOpen() && !role(0) && !scans);
    Reader io;
    Hash outer;
    persist::Overlay overlay{};
    std::vector<uint8_t> bitmap((kPayload-1)*page), scratch(iceland_audit::kScratch);
    assert(overlay.open(io,kPages,kIdentity,false,bitmap.data(),false) == persist::Open::Resumed);
    assert(g_system.resume(overlay,true,2,1,1,io,scratch.data()));
    assert(iceland_audit::check(g_system,overlay,io,mapping.data(),mapping.size(),iceland_audit_pin,
                                outer.stream(),scratch.data(),scratch.size(),&snapshot) ==
           iceland_audit::Result::Complete);
    assert(!role(0) && !scans && !held && transfers);
    for (unsigned i=0; i<4; ++i) {
        auto &m = registry[i];
        m.dev = rootDevice+i;
        m.id = 100+i;
        m.provider = providerID;
        m.container = 11;
        assert(iceland_media::parseUUID(ids[i],m.uuid));
    }
    iceland_ufs_io_lock();
    assert(frozen.publish(providerID,snapshot));
    iceland_ufs_io_unlock();
    // A transient absence before first binding must not poison discovery.
    assert(!role(0) && scans == 1 && !held);
    complete = true;
}

static void beforeRoot() {
    resolve(0,false,ids[0]);
    manifest(0,false,ids[0]);
    assert(native_verified_block_root_authorized(rootDevice) == 1);
    for (unsigned i=1; i<4; ++i) {
        assert(!role(i) && !native_verified_block_root_authorized(rootDevice+i));
        manifest(i,false,ids[i]);
        resolve(i,false,ids[i]);
    }
    assert(!iceland_verified_apfs_role(rootDevice,rootDevice,ids[2],1));
    assert(!native_verified_block_root_authorized(rootDevice+2));
    assert(role(0) == 1 && role(2) == 1);
}

static void allowed() {
    for (unsigned i=0; i<4; ++i) {
        const unsigned other = (i+1)%4;
        assert(role(i) == 1);
        const bool immutable = i==0 || i==2;
        assert(native_verified_block_root_authorized(rootDevice+i) == int(immutable));
        manifest(i,immutable,ids[i]);
        manifest(i,false,ids[other]);
        resolve(i,true,ids[i],13);
        assert(!iceland_verified_apfs_role(rootDevice+1,rootDevice+i,ids[i],roles[i]));
        assert(!iceland_verified_apfs_role(rootDevice,rootDevice+i,ids[other],roles[i]));
        assert(!iceland_verified_apfs_role(rootDevice,rootDevice+i,ids[i],roles[other]));
        assert(!iceland_verified_apfs_role(rootDevice,rootDevice+other,ids[i],roles[i]));
        assert(role(i) == 1);
    }
}

static void lookup() {
    for (const char *bad : {static_cast<const char *>(nullptr), "", "invalid", "00000000-0000-0000-0000-000000000000"}) {
        resolve(0,false,bad);
        manifest(0,false,bad);
    }
    resolve(0,false,ids[0],12);
    resolve(0,false,ids[0],6);
    assert(!native_verified_block_manifest_sha384(rootDevice,ids[0],nullptr));
    assert(!iceland_verified_apfs_role(NODEV,rootDevice,ids[0],1));
    assert(!iceland_verified_apfs_role(rootDevice,NODEV,ids[0],1));
    assert(!native_verified_block_root_authorized(NODEV));
    assert(!native_verified_block_root_authorized(rootDevice+77));
    for (auto value : {".", "..", ""}) {
        names[2] = value;
        resolve(2,false,ids[2]);
    }
    names[2] = "disk1s3";
    resolve(2,true,ids[2]);
}

static void fault(const char *mode) {
    uint8_t out[page];
    if (!strcmp(mode,"lost")) {
        complete=false;
        assert(!role(1));
        complete=true;
    } else if (!strcmp(mode,"foreign")) {
        ++registry[3].provider;
        assert(!role(2));
        --registry[3].provider;
    } else if (!strcmp(mode,"renumbered")) {
        registry[0].dev+=64;
        assert(!native_verified_block_root_authorized(rootDevice));
        registry[0].dev-=64;
    } else if (!strcmp(mode,"unmatched")) {
        registry[3].id+=64;
        resolve(0,false,"00000000-0000-0000-0000-000000000000");
        registry[3].id-=64;
    } else if (!strcmp(mode,"wrong-owner")) {
        registry[2].id+=64;
        assert(!native_verified_block_root_authorized(rootDevice+1));
        registry[2].id-=64;
    } else if (!strncmp(mode,"stop",4)) {
        stopDuringScan=true;
        if (!strcmp(mode,"stop")) assert(!role(0));
        else if (!strcmp(mode,"stop-manifest")) manifest(2,false,ids[2]);
        else if (!strcmp(mode,"stop-resolve")) resolve(1,false,ids[1]);
        else abort();
        stopDuringScan=false;
    } else if (!strcmp(mode,"write")) {
        frozenRejectWrite();
    } else if (!strcmp(mode,"repeat-header")) {
        assert(!frozenRead(0,1,out));
    } else if (!strcmp(mode,"range")) {
        assert(!frozenRead(iceland_system::kBlocks,1,out));
    } else {
        uint64_t block = iceland_system::kPayload + iceland_system::kMain;
        if (!strcmp(mode,"io")) ioError=true;
        else if (!strcmp(mode,"corrupt")) corrupt=block;
        else if (!strcmp(mode,"hole")) { block=64; corrupt=block+31; }
        else abort();
        assert(!frozenRead(block,1,out));
        ioError=false;
        corrupt=UINT64_MAX;
    }
    // Restoring the original bytes or identity cannot reopen this session.
    assert(!held);
    const auto before = scans, previous = transfers;
    for (unsigned i=0; i<4; ++i) {
        assert(!role(i) && !native_verified_block_root_authorized(rootDevice+i));
        resolve(i,false,ids[i]);
        manifest(i,false,ids[i]);
    }
    assert(!frozenRead(1,1,out) && !frozenOpen());
    assert(before == scans && previous == transfers);
}
} // namespace

int main(int argc, char **argv) {
    assert(argc==2);
    input();
    publish();
    if (!strcmp(argv[1],"root")) beforeRoot();
    else {
        assert(role(0) == 1);
        if (!strcmp(argv[1],"roles")) allowed();
        else if (!strcmp(argv[1],"lookup")) lookup();
        else fault(argv[1]);
    }
    assert(!held);
}
