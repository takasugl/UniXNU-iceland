# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Transform only the already pinned read-only NativeRamBlock trial."""


def trial_block(code):
    def once(old, new):
        nonlocal code
        if code.count(old) != 1:
            raise ValueError('wrong volatile trial input')
        code = code.replace(old, new)

    def section(first, end, new):
        if code.count(first) != 1 or code.count(end) != 1:
            raise ValueError('wrong volatile trial boundaries')
        start = code.index(first)
        once(code[start:code.index(end,start)], new)

    once('SM8850P UFS 4.1 system disk', 'OPD2513 volatile APFS trial')
    once('reportWriteProtection(bool *value) override { *value = true;',
         'reportWriteProtection(bool *value) override { *value = !iceland_trial_ready(getRegistryEntryID());')
    # There is no write-back cache or durability claim. Ordering is by
    # admission under gate for all transfers, including FUA, sync and stop.
    section('  IOReturn doSynchronizeCache() override {', '  IOReturn doSynchronize(UInt64,', '''
  IOReturn doSynchronizeCache() override {
    if (!gate) return kIOReturnNotReady;
    IOLockLock(gate);
    const bool ok = online && direct && iceland_trial_barrier(getRegistryEntryID());
    IOLockUnlock(gate);
    return ok ? kIOReturnSuccess : kIOReturnIOError;
  }
''')
    # The outer argument checks stay intact. Bypass all fallback media,
    # cached reads and old bitmap publication, including for new holes.
    section('  if (buffer->getDirection() == kIODirectionOut) { iceland_reject_frozen_write();',
            'void NativeRamBlock::stop(IOService *provider)', '''
  IOLockLock(gate);
  if (!online || !direct || !stage) { IOLockUnlock(gate); return kIOReturnNotReady; }
  const uint64_t id = getRegistryEntryID();
  const bool write = buffer->getDirection() == kIODirectionOut;
  uint64_t done = 0;
  bool ok = true;
  while (count) {
    const uint64_t chunk = count < kStagePages*8 ? count : kStagePages*8;
    const uint64_t bytes = chunk*512;
    if ((write && buffer->readBytes(done,stage,bytes) != bytes) ||
        !iceland_trial_transfer(id,block,chunk,write,stage) ||
        (!write && buffer->writeBytes(done,stage,bytes) != bytes)) {
      ok = false;
      break;
    }
    done += bytes;
    block += chunk;
    count -= chunk;
  }
  ok = ok && iceland_trial_barrier(id);
  if (!ok) iceland_reject_frozen_write();
  IOLockUnlock(gate);
  completion->action(completion->target,completion->parameter,
                     ok ? kIOReturnSuccess : kIOReturnIOError,ok ? done : 0);
  return kIOReturnSuccess;
}

''')
    section('  iceland_forget_media(getRegistryEntryID());', '  IOBlockStorageDevice::stop(provider);', '''
  if (gate) IOLockLock(gate);
  online = false;
  iceland_forget_media(getRegistryEntryID());
  if (gate) IOLockUnlock(gate);
''')
    if ('directDiskIO(' in code or 'writeBack = true;' in code or 'flushStore(false)' in code
            or 'native_data_write_back = 1;' in code or code.count('completion->action(') != 1):
        raise ValueError('unreviewed trial I/O path')
    return code
