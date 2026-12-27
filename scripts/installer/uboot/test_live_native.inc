// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host only. Use the exact authenticated disk and bitmap from the audit.
// Check a role-labelled trace against BOTH single-role replay and a
// continuing shared Data/VM stream. Neither may return stale sparse pages.
const char *replay(Reader &reader, const persist::Overlay &overlay,
                   const std::vector<uint8_t> &raw, iceland_audit::Pinned &trust,
                   const iceland_volume::Snapshot &base) {
    using namespace iceland_volume;
    VolumeMap m;
    if (!m.load(raw.data(),raw.size(),iceland_audit::Pinned::match,&trust)) return "map";
    using Disk = iceland_audit::Disk<Reader>;
    Disk disk(overlay,reader);
    const uint64_t batches = number(), rows = number();
    if (batches > 64 || rows > 65536 || rows < batches || (!batches && rows)) return "limits";
    const uint32_t capacity = rows ? uint32_t(rows) : 1;
    TrialDisk strict, shared;
    std::vector<uint8_t> a(TrialDisk::bytesFor(capacity)), b(a.size());
    if (!strict.attach(m,base,Disk::single,&disk,a.data(),a.size(),capacity,Disk::read) ||
        !shared.attach(m,base,Disk::single,&disk,b.data(),b.size(),capacity,Disk::read)) return "attach";
    uint64_t used = 0;
    for (uint64_t i=0; i<batches; ++i) {
        const uint64_t slot = number(), count = number();
        if ((slot != 1 && slot != 3) || !count || count > 16384 || count > rows-used ||
            !strict.select(unsigned(slot)) || (!i && !shared.select(0)) ||
            (slot == 3 && !shared.allowVM())) return "select";
        std::vector<uint8_t> batch(count*4104);
        if (fread(batch.data(),batch.size(),1,stdin) != 1) return "truncated";
        for (uint64_t j=0; j<count; ++j) {
            auto *entry = batch.data()+4104*j;
            const auto p = checkpoint::u64(entry);
            uint8_t copy[4096];
            if (p < checkpoint::mainPage || p >= checkpoint::mainPage+checkpoint::blocks ||
                (p == checkpoint::mainPage) != (j+1 == count)) return "range";
            for (auto *d : {&strict,&shared}) {
                if (!d->transfer(p*8,8,true,entry+8) || !d->transfer(p*8,8,false,copy) ||
                    memcmp(copy,entry+8,4096)) return "sector";
            }
        }
        for (auto *d : {&strict,&shared}) {
            if (!d->barrier() || !d->xid() || d->count() != used+count ||
                memcmp(d->records()+4104*used,batch.data(),batch.size())) return "finish";
        }
        if (strict.xid() != shared.xid()) return "shared";
        used += count;
    }
    if (used != rows || getchar() != EOF || ferror(stdin)) return "framing";
    printf("%llu\n",static_cast<unsigned long long>(strict.xid()));
    return nullptr;
}
