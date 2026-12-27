// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>
#include "test_sha384.h"
#include "IcelandVolumeStage.h"
#ifdef NDEBUG
#error "These tests require assertions"
#endif

using namespace iceland_stage;
using Bytes = std::vector<uint8_t>;
static_assert(cacheBegin==(64ull<<30) && cacheEnd==(128ull<<30));
struct Device {
    std::map<uint64_t,Bytes> rows;
    bool mounted=true, detached=false, live=true, cache=true;
    bool failSync=false, failGap=false, failCommit=false, loseOwner=false, remount=false;
    unsigned writes=0, repairs=0;
    uint8_t *tamper=nullptr;

    void detach() { mounted=false; detached=true; }
    bool guard() const { return live; }
    bool cacheMounted() const { return mounted; }
    bool cacheDetached() const { return detached; }
    bool read(uint64_t at, size_t n, uint8_t *out) {
        assert(at<end && n && n<=end-at && (at+n<=cacheBegin || at>=cacheEnd));
        memset(out,0,n);
        for (auto &[start,data] : rows)
            if (start>=at && start<at+n)
                memcpy(out+start-at,data.data(),data.size()<at+n-start ? data.size() : at+n-start);
        return true;
    }
    bool write(uint64_t at, size_t n, const uint8_t *data) {
        assert(live && at<end && n && n<=end-at && (at+n<=cacheBegin || at>=cacheEnd));
        if (at) assert(mounted && !detached && at>=page);
        else assert(!mounted && detached && !cache && n==page);
        ++writes;
        rows[at]=Bytes(data,data+n);
        if (tamper) {
            // Change the third offset during the batch. Even after the
            // initial overlap check no write may enter the mounted cache.
            for (unsigned k=0;k<8;++k) tamper[k]=uint8_t((cacheBegin/chunk)>>(8*k));
            tamper=nullptr;
        }
        return true;
    }
    bool zero(uint64_t at, uint64_t n, bool repair) {
        assert(detached && !mounted && live && at && at<end && n && n<=end-at);
        if (repair) {
            if (failGap) return false;
            ++repairs;
            if (at<cacheEnd && at+n>cacheBegin) cache=false;
            if (remount) { mounted=true; detached=false; }
        } else {
            if (cache && at<cacheEnd && at+n>cacheBegin) return false;
            if (loseOwner) live=false;
        }
        return true;
    }
    bool sync() const { return !failSync && !(failCommit && rows.count(0)); }
};

int main(int argc, char **argv) {
    assert(argc==2);
    auto is = [&](const char *name) { return !strcmp(name,argv[1]); };
    uint8_t pin[48], id[16], digest[48];
    Bytes index(112+5*56), src(4*chunk+25*page), buf(chunk);
    assert(fread(pin,1,48,stdin)==48 && fread(id,1,16,stdin)==16 && fread(digest,1,48,stdin)==48);
    assert(fread(index.data(),1,index.size(),stdin)==index.size());
    assert(fread(src.data(),1,src.size(),stdin)==src.size() && getchar()==EOF && !ferror(stdin));
    Hash h;
    Device dev;
    CacheStage stage;
    auto open=[&](CacheStage &s) { return s.open(index.data(),index.size(),digest,pin,id,7,8,h.stream()); };
    auto put=[&] { return stage.put(dev,0,5,src.data(),src.size()); };
    auto seal=[&] { return stage.seal(dev,src.data(),buf.data()); };
    auto finish=[&] { return stage.finish(dev,src.data(),buf.data()); };
    auto protectedCache=[&] {
        assert(dev.cache && !dev.repairs && !dev.rows.count(0));
        dev.detach();
        assert(!finish() && !put() && dev.cache && !dev.repairs && !dev.rows.count(0));
        return 0;
    };
    if (is("bad-pin")) digest[0]^=1;
    if (is("bad-pin") || is("collision")) {
        assert(!open(stage) && !put() && !dev.writes);
        return protectedCache();
    }
    assert(open(stage));
    if (is("bad-data")) src.back()^=1;
    if (is("wrong-phase")) dev.detach();
    if (is("forged-offset")) dev.tamper=index.data()+112+56*2;
    if (is("failure")) dev.failSync=true;
    if (is("bad-data") || is("wrong-phase") || is("forged-offset") || is("failure")) {
        assert(!put() && !seal());
        if (is("bad-data") || is("wrong-phase")) assert(!dev.writes);
        return protectedCache();
    }
    if (is("skip")) {
        assert(!stage.put(dev,1,1,src.data()+chunk,chunk) && !dev.writes);
        return protectedCache();
    }
    assert(stage.put(dev,0,2,src.data(),2*chunk));
    if (is("interrupted") || is("stale")) {
        CacheStage restart;
        assert(open(restart));
        if (is("stale")) {
            assert(!restart.put(dev,2,3,src.data()+2*chunk,src.size()-2*chunk));
            assert(dev.cache && !dev.repairs && dev.writes==2);
            return 0;
        }
        assert(restart.put(dev,0,5,src.data(),src.size()) && restart.seal(dev,src.data(),buf.data()));
        dev.detach();
        assert(restart.finish(dev,src.data(),buf.data()) && restart.check(dev,buf.data()));
        assert(dev.writes==8 && !dev.cache);
        return 0;
    }
    if (is("missing")) {
        assert(!seal());
        return protectedCache();
    }
    assert(stage.put(dev,2,3,src.data()+2*chunk,src.size()-2*chunk));
    assert(dev.rows.size()==5 && !dev.rows.count(0));
    if (is("unsealed")) { dev.detach(); return protectedCache(); }
    if (is("ambiguous-detach")) {
        dev.detached=true;
        assert(!seal());
        return protectedCache();
    }
    if (is("readback")) dev.rows.at(cacheEnd)[5]^=1;
    if (is("bad-head")) src[0]^=1;
    if (is("alias")) {
        assert(!stage.seal(dev,src.data(),src.data()));
        return protectedCache();
    }
    if (is("readback") || is("bad-head")) {
        assert(!seal());
        return protectedCache();
    }
    assert(seal() && dev.cache && !dev.repairs);
    if (is("write-after-seal")) { assert(!put()); return protectedCache(); }
    if (!is("still-mounted")) dev.detach();
    if (is("ambiguous")) dev.mounted=true;
    if (is("not-detached")) dev.detached=false;
    if (is("changed-target")) {
        Device other=dev;
        assert(!stage.finish(other,src.data(),buf.data()) && other.cache && !other.repairs);
        return protectedCache();
    }
    if (is("revoked")) dev.live=false;
    if (is("changed-row")) dev.rows.at(cacheEnd)[3]^=1;
    if (is("changed-index")) index[40]^=1;
    if (is("torn-header")) dev.rows[0]=Bytes(page,0xdd);
    if (is("remounted")) dev.remount=true;
    if (is("gap-failure")) dev.failGap=true;
    if (is("late-revoke")) dev.loseOwner=true;
    if (is("final-sync")) dev.failCommit=true;
    if (is("valid") || is("final-sync")) {
        assert(finish()==is("valid"));
        assert(!dev.cache && dev.rows.count(0) && dev.writes==6);
        assert(!put() && !finish());
        CacheStage fresh;
        assert(open(fresh) && fresh.check(dev,buf.data()) && dev.writes==6);
        dev.rows.at(cacheEnd).back()^=1;
        assert(!fresh.check(dev,buf.data()));
        return 0;
    }
    assert(!finish());
    if (is("torn-header")) { assert(dev.cache && !dev.repairs && dev.writes==5); return 0; }
    if (is("late-revoke") || is("remounted")) { assert(!dev.rows.count(0)); return 0; }
    return protectedCache();
}
