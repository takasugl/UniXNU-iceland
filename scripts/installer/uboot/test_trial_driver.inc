// SPDX-License-Identifier: BSD-2-Clause-Patent
static int exercise(const char *mode) {
    uint8_t data[4096]{};
    constexpr auto sector = (iceland_system::kMain+500)*8;
    auto io = [&](bool write, uint64_t p=sector) {
        return iceland_trial_transfer(providerID,p,8,write,data);
    };
    assert(iceland_trial_ready(providerID) && io(false) && iceland_trial_barrier(providerID));
    if (!strcmp(mode,"early")) assert(!io(true));
    else if (!strcmp(mode,"owner")) {
        assert(native_verified_block_root_authorized(rootDevice));
        assert(!role(1) && !io(true));
    } else if (!strcmp(mode,"wrong")) {
        assert(!iceland_trial_transfer(providerID+1,sector,8,true,data));
    } else {
        assert(role(0) && role(2));
        resolve(1,true,ids[1]);
        if (!strcmp(mode,"resolve")) assert(!io(true));
        else {
            assert(role(1));
            memset(data,0x73,sizeof(data));
            assert(io(true) && iceland_trial_barrier(providerID));
            memset(data,0,sizeof(data));
            assert(io(false));
            for (auto c : data) assert(c==0x73);
            if (!strcmp(mode,"data") || !strcmp(mode,"vm")) {
                if (!strcmp(mode,"vm")) assert(role(3) && role(3));
                assert(role(1) && io(false) && iceland_trial_barrier(providerID));
                return 0;
            }
            if (!strcmp(mode,"reuse")) {
                for (unsigned i=0; i<2*trialLimit; ++i) {
                    data[0]=uint8_t(i);
                    assert(io(true));
                }
                data[0]=0;
                assert(iceland_trial_barrier(providerID) && io(false) && data[0]==0xff);
                assert(!io(true,(iceland_system::kMain+220)*8));
            }
            else if (!strcmp(mode,"loss")) { complete=false; assert(!role(1)); }
            else if (!strcmp(mode,"stop")) { stopDuringScan=true; assert(!role(0)); }
            else if (!strcmp(mode,"immutable")) assert(!io(true,(iceland_system::kMain+200)*8));
            else {
                assert(!strcmp(mode,"corrupt"));
                corrupt=iceland_system::kPayload+iceland_system::kMain;
                assert(!io(false,iceland_system::kMain*8));
            }
        }
    }
    assert(!io(false) && !iceland_trial_barrier(providerID) && !iceland_trial_ready(providerID));
    assert(!held && !role(0));
    return 0;
}
