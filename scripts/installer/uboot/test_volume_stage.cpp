// SPDX-License-Identifier: BSD-2-Clause-Patent
// Sparse synthetic destination, never a device.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>
#include "test_sha384.h"
#include "IcelandVolumeStage.h"

using namespace iceland_stage;
using Bytes = std::vector<uint8_t>;
struct Target {
    std::map<uint64_t, Bytes> runs;
    unsigned writes=0, syncs=0, fail=0;
    bool live=true, dirty=false, failGaps=false;
    bool guard() { return live; }
    bool read(uint64_t at, size_t length, uint8_t *out) {
        assert(at+length<=end && !(at%page) && !(length%page));
        memset(out,0,length);
        for (auto &[offset,data] : runs)
            if (offset>=at && offset<at+length) {
                assert(offset+data.size()<=at+length);
                memcpy(out+offset-at,data.data(),data.size());
            }
        return true;
    }
    bool write(uint64_t at, size_t length, const uint8_t *data) {
        assert(at+length<=end && length && !(at%page) && !(length%page));
        if (++writes==fail) return false;
        runs[at]=Bytes(data,data+length);
        return true;
    }
    bool zero(uint64_t at, uint64_t size, bool repair) {
        assert(at>=chunk && at+size<=end && size && !(at%chunk));
        if (failGaps || (!repair && dirty)) return false;
        dirty=false;
        return true;
    }
    bool sync() { return ++syncs!=fail; }
};
static uint8_t pin[48], id[16], digest[48];
int main() {
    assert(fread(pin,1,48,stdin)==48 && fread(id,1,16,stdin)==16 && fread(digest,1,48,stdin)==48);
    Bytes index(112+56*5), data(4*chunk+25*page);
    assert(fread(index.data(),1,index.size(),stdin)==index.size());
    assert(fread(data.data(),1,data.size(),stdin)==data.size() && getchar()==EOF);
    Hash hash;
    Target io;
    auto open=[&](Stage &s){return s.open(index.data(),index.size(),digest,pin,id,7,8,hash.stream());};
    auto batch=[&](Stage &s){return s.put(io,0,5,data.data(),data.size());};
    Bytes buf(chunk);
    auto finish=[&](Stage &s){return s.finish(io,data.data(),buf.data());};
    Stage s{};
    assert(open(s));
    assert(!s.put(io,0,5,data.data(),data.size()-1) && !io.writes);
    Stage rejected{};
    index.back()^=1;
    assert(!open(rejected));
    index.back()^=1;
    assert(!batch(rejected));
    for (int step=1;step<=5;++step) {
        Stage trial{};
        io=Target{};
        io.fail=step;
        assert(open(trial) && !batch(trial) && !io.runs.count(0));
    }
    io=Target{};
    Stage next{};
    assert(open(next));
    data.back()^=1;
    assert(!batch(next) && !io.writes);
    data.back()^=1;
    assert(next.put(io,0,2,data.data(),chunk*2));
    assert(!finish(next) && !io.runs.count(0));
    assert(next.put(io,2,3,data.data()+chunk*2,data.size()-chunk*2));
    assert(!io.runs.count(0));
    io.runs.at(3*chunk).front()^=1;
    assert(!finish(next) && !io.runs.count(0));
    assert(batch(next));
    io.failGaps=true;
    assert(!finish(next) && !io.runs.count(0));
    io.failGaps=false;
    io.dirty=true;
    assert(finish(next) && !io.dirty && io.runs.at(0)==Bytes(data.begin(),data.begin()+page));
    assert(!batch(next) && !finish(next));
    assert(next.check(io,buf.data()));
    io.dirty=true;
    assert(!next.check(io,buf.data()) && io.dirty);
    io.live=false;
    assert(!next.check(io,buf.data()) && !batch(next));
    puts("stage checked");
}
