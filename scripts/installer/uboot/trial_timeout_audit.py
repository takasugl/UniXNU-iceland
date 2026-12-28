# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Verify the reviewed ARM64e mount timer in native and fileset XNU.

This is a strict compiler-profile check on already authenticated, immutable
inputs. A new compiler or a change to trial_timeout requires re-review.
It checks selected instructions and direct calls, not reachability, firmware
behavior, write protection or boot authorization. No device or file access.
"""
from bisect import bisect_right
import struct

BEGIN = 'iceland_trial_mount_begin'
DONE = 'iceland_trial_mount_done'
RESET = 'opd2513_psci_reset_now'
WAIT = '_ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec'
ALLOC = 'thread_call_allocate_with_options'
CLOCK = 'clock_interval_to_deadline'
ENTER = 'thread_call_enter_delayed'
CANCEL = 'thread_call_cancel_wait'
FREE = 'thread_call_free'
SECONDS = 900
LOCAL = ('ice_expire', 'ice_diag_ram', 'load_init_program_at_path', 'ice_vm', 'ice_recheck')
DATA = ('ice_state', 'ice_timer')
PUBLIC = (BEGIN, DONE, RESET, WAIT, ALLOC, CLOCK, ENTER, CANCEL, FREE, 'IOFindBSDRoot',
          'IOSetRecoveryBoot', 'load_init_program', 'vfsinit', 'native_owner_publish_boot_manifest')
KINDS = {**dict.fromkeys(LOCAL + DATA, 0x0e), **dict.fromkeys(PUBLIC, 0x0f), 'bsd_init': 0x1e}


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _commands(blob, base, kind):
    _need(type(blob) is bytes and 0 <= base <= len(blob)-32, 'missing Mach-O')
    magic, cpu, sub, mode, count, size, _, _ = struct.unpack_from('<8I', blob, base)
    pos = base+32
    end = pos+size
    _need((magic, cpu, sub, mode) == (0xfeedfacf, 0x100000c, 0xc0000002, kind)
          and count <= 4096 and end <= len(blob), 'unexpected arm64e header')
    for _ in range(count):
        _need(pos+8 <= end, 'missing load command')
        tag, n = struct.unpack_from('<II', blob, pos)
        _need(8 <= n <= end-pos and n % 8 == 0, 'invalid load command')
        if tag == 25:
            _need(n >= 72 and n == 72+80*struct.unpack_from('<I', blob, pos+64)[0], 'bad segment')
            vm, size, off, length = struct.unpack_from('<4Q', blob, pos+24)
            _need(length <= size and vm+size <= 1 << 64 and off+length <= len(blob), 'segment bounds')
        yield tag, blob[pos:pos+n]
        pos += n
    _need(pos == end, 'load command length')


def _kernel(blob):
    offsets = set()
    found = {}
    for tag, row in _commands(blob, 0, 12):
        if tag != 0x80000035:
            continue
        _need(len(row) >= 32, 'short fileset entry')
        pos, key = struct.unpack_from('<QI', row, 16)
        name, sep, _ = row[key:].partition(b'\0')
        _need(key >= 32 and name and sep and pos % 8 == 0 and pos >= 32+struct.unpack_from('<I', blob, 20)[0]
              and pos+32 <= len(blob) and pos not in offsets and name not in found, 'invalid fileset entry')
        offsets.add(pos)
        found[name] = pos
    pos = found.get(b'com.apple.kernel')
    _need(pos is not None, 'missing kernel member')
    list(_commands(blob, pos, 2))
    return pos


# The optimizer emits separate success and failure exits for RAM binding.
STAGES = {'bsd_init': (3, 11, 12, 13), 'load_init_program': (14, 15),
          'iceland_system_resume': (8, 9, 9), '_ZN9NativeUfs5startEP9IOService': (10,)}


DETAILED = dict(STAGES, bsd_init=(3, *range(16, 24), 11, 12, 13), bsd_autoconf=(24, 25, 26))
PROBES = dict(DETAILED, native_legacy_display_late_probe=tuple(range(27, 46)))


def _symbols(blob, base, *, journal=False, post=False, pid1=False):
    kinds = KINDS.copy()
    if pid1:
        kinds.update(ice_pid1_observe=0x0e, thread_info=0x0f, thread_get_block_hint=0x0f,
                     thread_deallocate=0x0f, get_bsdthread_info=0x0f)
    if post:
        kinds.update(ice_post_begin=0x0e, ice_post_sample=0x0e, ice_post_end=0x0e,
                     iceland_trial_post_reset=0x0f)
    if journal:
        kinds.update(native_legacy_display_late_probe=0x0f, bsd_autoconf=0x0f, opd_ufs_read10=0x0e, opd_ufs_scsi=0x0e,
                     iceland_trial_stage=0x0f, ice_log_save_locked=0x0e,
                     iceland_system_resume=0x0f, _ZN9NativeUfs5startEP9IOService=0x0f)
    # Fileset members use absolute file offsets, including LC_SYMTAB.
    segments, table, index = {}, None, 0
    for tag, row in _commands(blob, base, 2):
        if tag == 2:
            _need(table is None and len(row) == 24, 'ambiguous symbol table')
            table = struct.unpack_from('<4I', row, 8)
        if tag != 25:
            continue
        name = row[8:24].rstrip(b'\0')
        _need(name not in segments, 'duplicate segment')
        vm, size, off, length, _, prot, count = struct.unpack_from('<4Q3I', row, 24)
        segments[name] = vm, size, off, length, prot, range(index+1, index+count+1)
        index += count
    _need(table and {b'__TEXT_EXEC', b'__DATA', b'__LINKEDIT'} <= segments.keys(), 'missing segments')
    text, _, pos, size, rx, code_sections = segments[b'__TEXT_EXEC']
    data, span, _, initialized, rw, data_sections = segments[b'__DATA']
    _, _, link, length, _, _ = segments[b'__LINKEDIT']
    start, count, strings, length_names = table
    _need(rx == 5 and rw == 3 and text+size <= data and pos+size <= link and 0 < count <= 1_000_000
          and link <= start < start+16*count <= strings < strings+length_names <= link+length,
          'invalid executable or symbol bounds')
    names = blob[strings:strings+length_names]
    wanted = {b'_'+key.encode(): key for key in kinds}
    found, starts = {}, []
    for idx, kind, section, flags, address in struct.iter_unpack(
            '<IBBHQ', memoryview(blob)[start:start+16*count]):
        if kind & 0xe0:  # STAB entries are not definitions.
            continue
        if kind & 0x0e == 0x0e and text <= address < text+size:
            starts.append(address)
        end = names.find(b'\0', idx, idx+128)
        key = wanted.get(names[idx:end]) if end >= 0 else None
        if key is None:
            continue
        _need(key not in found and kind == kinds[key] and not flags & 0xc0,
              'ambiguous or weak timer dependency')
        if key in DATA:
            width = 8 if key == 'ice_timer' else 4
            _need(section in data_sections and data+initialized <= address <= data+span-width
                  and address % width == 0, 'timer storage outside zero-fill')
        else:
            _need(section in code_sections and text <= address < text+size and address % 4 == 0,
                  'function outside executable')
        found[key] = address
    _need(found.keys() == kinds.keys() and len(set(found.values())) == len(found)
          and abs(found['ice_state']-found['ice_timer']) >= 8, 'missing or aliased timer symbol')
    return found, pos-text, sorted(starts+[text+size])


def _edges(words, pc, targets):
    result = []
    for i, op in enumerate(words):
        if op & 0x7c000000 == 0x14000000:  # B / BL, signed imm26 in words
            dest = pc + 4*(i+((op & 0x3ffffff) ^ 0x2000000)-0x2000000)
            if dest in targets:
                result.append((i, targets[dest], bool(op >> 31)))
    return result


def _ref(words, pc, i, reg, action):
    # Decode ADRP and its adjacent ADD Xn,Xn / STR or LDR X0,[Xn].
    first, second = words[i:i+2]
    low = {'add': 0x91000000 | reg, 'load': 0xf9400000, 'store': 0xf9000000}[action] | reg << 5
    _need(first & 0x9f00001f == 0x90000000 | reg and second & ~0x3ffc00 == low, 'wrong address pair')
    pages = ((first >> 5 & 0x7ffff) << 2) | (first >> 29 & 3)
    return ((pc+4*i) & ~4095) + (((pages ^ 0x100000)-0x100000) << 12) + (
        (second >> 10 & 4095) * (1 if action == 'add' else 8))


def _inspect(blob, base):
    symbols, offset, starts = _symbols(blob, base)
    targets = {addr: name for name, addr in symbols.items()}
    normalized = {}

    def code(name):
        pc = symbols[name]
        n = starts[bisect_right(starts, pc)]-pc
        _need(0 < n <= 64*1024 and n % 4 == 0, 'invalid function bounds')
        ops = struct.unpack_from(f'<{n//4}I', blob, offset+pc)
        # Prelink moves data segments to different pages.
        normalized[name] = tuple(op & 0x9f00001f if op & 0x9f000000 == 0x90000000 else op for op in ops)
        return ops, _edges(ops, pc, targets)

    _, root = code('bsd_init')
    _, find = code('IOFindBSDRoot')
    _, init = code('load_init_program')
    _need([(k, link) for _, k, link in root] == [(BEGIN, True), ('vfsinit', True), ('IOFindBSDRoot', True)]
          and [(k, link) for _, k, link in find] == [(WAIT, True)]*2, 'bad root wait or automatic recovery')
    seq = [k for _, k, link in init if link]
    _need(len(seq) == len(init) and seq[:5] == ['native_owner_publish_boot_manifest', 'ice_vm',
          'ice_recheck', 'ice_recheck', DONE] and seq[5:] == ['load_init_program_at_path']*4,
          'timer must disarm after volume checks and before launchd')

    begin, arm = code(BEGIN)
    done, finish = code(DONE)
    expire, fire = code('ice_expire')
    reset, route = code(RESET)
    _need(len(begin) == 60 and len(done) == 25 and len(expire) == 12 and
          arm == [(22, ALLOC, True), (31, CLOCK, True), (38, ENTER, True),
                  (46, CANCEL, True), (48, FREE, True)] and finish == [(14, CANCEL, True), (16, FREE, True)]
          and fire == [(10, RESET, False)] and [(k, link) for _, k, link in route] == [('ice_diag_ram', True)],
          'wrong timer or reset route')
    _need(_ref(begin, symbols[BEGIN], 13, 16, 'add') == symbols['ice_expire']
          and begin[16:18] == (0xdac10230, 0xaa1003e0)  # PACIA X16,X17; MOV X0,X16
          and begin[19:22] == (0xd2800001, 0x52800022, 0x52800023)  # NULL, kernel priority, ONCE
          and begin[28:31] == (0x52800000 | SECONDS << 5, 0x52800001 | (10**9 & 65535) << 5,
                              0x72a00001 | (10**9 >> 16) << 5), 'wrong callback or timer interval')
    _need(_ref(begin, symbols[BEGIN], 23, 20, 'store') == symbols['ice_timer'] ==
          _ref(done, symbols[DONE], 12, 19, 'load') and _ref(begin, symbols[BEGIN], 8, 19, 'add')
          == symbols['ice_state'], 'timer state or handle mismatch')
    # Allocation and submission must use the same timer slot. Reload the
    # deadline from the stack result, then reload the drained call for free.
    _need(begin[36] == 0xf9400280 | (begin[24] & 0x3ffc00) and begin[37] == 0xf94007e1
          and done[15] == done[13], 'wrong timer reload')
    # NEW -> STARTING -> WAITING. The first enqueue must return false.
    _need(begin[6] == 0x52800008 and begin[10:13] == (0x52800029, 0x88e8fe69, 0x35000568)
          and begin[18] == 0x52800035 and begin[32:36] == (0x52800048, 0x88f5fe68, 0x710006bf, 0x540001c1)
          and begin[39] == 0x340001e0 and begin[54] == 0x52800020 and done[23] == 0x52800000,
          'invalid start or cancellation result')
    for name, words, phase, lose in ((DONE, done, 3, 23), ('ice_expire', expire, 4, 11)):
        # Only one CASAL from WAITING (2) may win. On failure branch past the side effect.
        _need(_ref(words, symbols[name], 1, 8, 'add') == symbols['ice_state'] and
              words[3:8] == (0x52800009 | phase << 5, 0x5280004a, 0x88eafd09,
                             0x7100095f, 0x54000001 | (lose-7) << 5)
              and words[-1] == 0xd65f03c0, 'invalid cancellation or expiry claim')
    # PSCI SYSTEM_RESET, x1..x3 cleared, exactly one SMC #0.
    _need(reset.count(0xd4000003) == 1, 'missing or duplicate reset')
    i = reset.index(0xd4000003)
    _need(i >= 6 and reset[i-6:i] == (0x52800128, 0x72b08008, 0xaa0803e0,
                                      0xaa1f03e1, 0xaa1f03e2, 0xaa1f03e3), 'wrong PSCI call')
    return normalized


def verify(native: bytes, kernel: bytes) -> dict:
    """Raise ValueError on mismatch. No boot or device state is inferred."""
    _need(type(native) is type(kernel) is bytes and 0 < len(native) <= 32 << 20
          and 0 < len(kernel) <= 200 << 20, 'expected bounded immutable inputs')
    _need(_inspect(native, 0) == _inspect(kernel, _kernel(kernel)), 'prelink changed timer instructions')
    return {'mount_timeout_seconds': SECONDS, 'executables_checked': 2}


def check_read_clock(words, commands):
    """Verify ISB + MRS CNTPCT_EL0 around the primary and retry read sites."""
    reads = tuple(i for i, op in enumerate(words) if op & ~31 == 0xd53be020)
    _need(len(reads) == 3 and len(commands) == 2
          and reads[0] < commands[0] < commands[1] < reads[1] < reads[2]
          and all(i and words[i-1] == 0xd5033fdf and words[i] & 31 != 31 for i in reads),
          'missing or displaced UFS read clock')


def _stages(blob, base, stages=STAGES):
    symbols, delta, starts = _symbols(blob, base, journal=True)

    def calls(name, target):
        pc = symbols[name]
        length = starts[bisect_right(starts, pc)] - pc
        _need(0 < length <= 65536 and length % 4 == 0, 'invalid journal caller')
        words = struct.unpack_from(f'<{length//4}I', blob, pc+delta)
        sites = _edges(words, pc, {symbols[target]: target})
        _need(all(link and i for i, _, link in sites), 'unexpected journal branch')
        if name == 'opd_ufs_read10':
            check_read_clock(words, tuple(i for i, _, _ in sites))
        return tuple(words[i-1] for i, _, _ in sites)

    if 'bsd_autoconf' in stages:
        calls('opd_ufs_read10', 'opd_ufs_scsi')
    for name, codes in stages.items():
        # This compiler uses MOV W0, #stage immediately before each BL.
        _need(calls(name, 'iceland_trial_stage') == tuple(0x52800000 | n << 5 for n in codes),
              'missing or altered diagnostic stage in '+name)
    _need(len(calls('iceland_trial_stage', 'ice_log_save_locked')) == 1, 'missing stage recorder')


def verify_stages(native: bytes, kernel: bytes, *, trace_bsd=False, trace_probes=False) -> dict:
    """Require the reviewed stage calls in both timed diagnostic executables."""
    report = verify(native, kernel)
    _need(type(trace_bsd) is type(trace_probes) is bool and (trace_bsd or not trace_probes),
          'choose a journal profile')
    stages = PROBES if trace_probes else DETAILED if trace_bsd else STAGES
    _stages(native, 0, stages)
    _stages(kernel, _kernel(kernel), stages)
    return dict(report, journal_stages=len(set().union(*stages.values())))


def check_post(blob, base, *, pid1=False):
    """Additional check for the pinned RAM trial with bounded post-mount tracing."""
    symbols, delta, starts = _symbols(blob, base, journal=True, post=True, pid1=pid1)
    targets = {addr: name for name, addr in symbols.items()}

    def code(name):
        pc = symbols[name]
        length = starts[bisect_right(starts, pc)] - pc
        _need(0 < length <= 65536 and length % 4 == 0, 'invalid post-mount caller')
        words = struct.unpack_from(f'<{length//4}I', blob, pc+delta)
        return words, _edges(words, pc, targets)

    _, init = code('load_init_program')
    stage = 'iceland_trial_stage'
    _need([name for _, name, link in init if link and name in (stage, DONE, 'ice_post_begin')]
          == [stage, DONE, 'ice_post_begin', stage], 'unexpected post-mount arm point')
    words, arm = code('ice_post_begin')
    _need([(name, link) for _, name, link in arm] == [(ALLOC, True), (CLOCK, True), (ENTER, True)]*4,
          'unexpected observation timer calls')
    for i, seconds in enumerate((100, 5, 30, 90)):
        idx, tick, submit = [site for site, _, _ in arm[3*i:3*i+3]]
        callback = 'ice_post_sample' if i else 'ice_post_end'
        _need(idx >= 8 and (tick, submit) == (idx+8, idx+11)
              and _ref(words, symbols['ice_post_begin'], idx-8, 16, 'add') == symbols[callback]
              and words[idx-5:idx] == (0xdac10230, 0xaa1003e0, 0x52800001 | seconds << 5, 0x52800022, 0x52800023)
              and words[tick-3:tick] == (0x52800000 | seconds << 5, 0x52994001, 0x72a77341),
              'unexpected one-shot callback or delay')
    reset = 'iceland_trial_post_reset'
    _need(code('ice_post_end')[1] == [(1, reset, False)]
          and [(k, link) for _, k, link in code(reset)[1]] == [(RESET, False)], 'unexpected post reset')
    sample, sites = code('ice_post_sample')
    # The compiler merges the three branches before a common tail call.
    offset = 2 if pid1 else 0
    if pid1:
        _need(sites[:1] == [(22, 'ice_pid1_observe', True)] and sample[21] == 0xaa1303e0,
              'missing PID 1 thread observation')
        sites = sites[1:]
        _, observation = code('ice_pid1_observe')
        _need([name for _, name, _ in observation] == [
            'thread_info', 'get_bsdthread_info', 'thread_get_block_hint', 'thread_deallocate'],
            'unexpected PID 1 thread observation')
    _need(sites == [(39+offset, stage, False)] and sample[21+offset:39+offset] == (
        0x7100167f, 0x54000120, 0x71016a7f, 0x540000a0, 0x71007a7f, 0x540001c1,
        0x528005e0, 0x14000004, 0x52800600, 0x14000002, 0x528005c0, 0xa9447bfd,
        0xa9434ff4, 0x910143ff, 0xd50323ff, 0xca1e07d0, 0xb6f00050, 0xd4388e20),
        'unexpected post sample dispatch')
