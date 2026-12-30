# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Optional OPD2513 sensor objects. Requires a private registry outside the checkout."""
import os
import hashlib
import json
from pathlib import Path


def prepare_rpc(sheng, out):
    # Keep the dependency intact. Both generated headers are private build inputs.
    for name, pin in [
        ('QcomFastrpcProto.h', '15cf72637da843012e9174b2276b111c445dfcdf3fdeffe8c396f33fa3ecd390'),
        ('QcomFastrpcListener.h', 'aeb79f7207c5013261eb3a7e4860266c78eac14c2ae0c5b0123cfa513689d160'),
    ]:
        data = (sheng / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != pin:
            raise ValueError(f'Unreviewed FastRPC header: {name}')
        text = data.decode()

        def edit(old, new, count=1):
            nonlocal text
            if text.count(old) != count:
                raise ValueError(f'Unexpected {name} layout at {old}')
            text = text.replace(old, new)

        if name.endswith('Proto.h'):
            # Linux fastrpc.c kaanapali_soc_data, compute-cb@3. Low 32 bits are the DMA address.
            edit('!page_pa ||', '!page_pa || page_pa > 0x100000000ull - QCOM_FASTRPC_PAGE_SIZE ||', 3)
            edit('QCOM_FASTRPC_SID_INDEX << 32', 'QCOM_FASTRPC_SID_INDEX << 56')
            edit('const uint32_t err_bytes = 64u;', 'const uint32_t err_bytes = 256u;')
        else:
            edit('kPath[] QCOM_FLIS_DC', 'kPath[]')
            edit('!heap_pa ||', '!heap_pa || (heap_pa & 4095u) || heap_pa > 0x100000000ull - FLIS_HEAP_MIN_BYTES ||')
            edit('case 24u: /* fremove */', '    return FLIS_AEE_SUCCESS;\n        case 24u: /* fremove */')
            edit('case 30u: /* rmdir */\n            return FLIS_AEE_SUCCESS;', 'case 30u: /* rmdir */\n            return FLIS_AEE_EUNSUP;')
            edit('if (sub == 32u || sub == 33u) return FLIS_AEE_SUCCESS;', 'if (sub == 32u || sub == 33u) return FLIS_AEE_EUNSUP;')
            edit('    if (!ok && is_write) {', "    if (!ok && *mode == 'r') return FLIS_AEE_EFILE;\n    if (!ok && is_write) {")
            edit('cur + blen > in_req_len', 'cur > in_req_len || blen > in_req_len - cur')
            edit('ocs + blen > FLIS_PREV_CAP', 'ocs > FLIS_PREV_CAP || blen > FLIS_PREV_CAP - ocs')
            edit('args[0].pv && args[1].pv && args[1].len >=', 'args[0].pv && args[0].len >= 4u && args[1].pv && args[1].len >=', 2)
            edit('return arg && arg->pv && arg->len > 0u && arg->pv[arg->len - 1u] == 0;', '''
    if (!arg || !arg->pv || !arg->len || arg->pv[arg->len - 1u]) return 0;
    for (uint32_t i = 0; i + 1u < arg->len; ++i) if (!arg->pv[i]) return 0;
    return 1;''')
            edit('    uint8_t *buf = NULL;', '''
    size_t path_len = 0;
    while (name[path_len]) if (++path_len >= sizeof(l->files[slot].path)) return FLIS_AEE_EFILE;
    if (!path_len || !mode || !*mode) return FLIS_AEE_EBADPARM;
    if ((*mode != 'r' && *mode != 'w' && *mode != 'a') ||
        !(mode[1] == 0 || qcom_flis_streq(mode+1, "b") || qcom_flis_streq(mode+1, "+") ||
          qcom_flis_streq(mode+1, "b+") || qcom_flis_streq(mode+1, "+b"))) return FLIS_AEE_EBADPARM;
    if (is_write && (!l->write_cb || !sheng_sns_vfs_can_write(name))) return FLIS_AEE_EFILE;
    uint8_t *buf = NULL;''')
            edit('            (void)l->write_cb(l->cb_ctx, l->files[slot].path, 0u, NULL, 0u);', '''
            if (l->write_cb(l->cb_ctx, name, 0u, NULL, 0u)) {
                l->files[slot].used = 0;
                return FLIS_AEE_EFILE;
            }''')
            edit('    l->files[slot].cap = len;\n    l->files[slot].pos = 0u;',
                 "    l->files[slot].cap = len;\n    l->files[slot].pos = (*mode == 'a') ? len : 0u;")
            # The listener's file snapshot is separate from the overlay. Refresh it after every write.
            a = text.index('                const uint32_t wlen =')
            b = text.index('                qcom_flis_w32(args[2].pv + 0, req);', a)
            text = text[:a] + '''
                if (fd < 1u || fd > FLIS_MAX_FILES || req > args[1].len || !l->write_cb ||
                    !l->read_cb || !l->free_cb) return FLIS_AEE_EFILE;
                FlisFile *f = &l->files[fd - 1u];
                if (!f->used || !f->writable || req > UINT32_MAX - f->pos) return FLIS_AEE_EFILE;
                if (req) {
                    if (!args[1].pv || l->write_cb(l->cb_ctx, f->path, f->pos, args[1].pv, req))
                        return FLIS_AEE_EFILE;
                    uint8_t *fresh = NULL;
                    uint32_t size = 0;
                    if (l->read_cb(l->cb_ctx, f->path, &fresh, &size)) return FLIS_AEE_EFILE;
                    if (f->data) l->free_cb(l->cb_ctx, f->data);
                    f->data = fresh;
                    f->cap = f->len = size;
                    f->pos += req;
                }
''' + text[b:]
        (out / name).write_text(text)


def hid_objects(src, sheng, out, include, api):
    # Same ABI contract as UniXNU-sheng's macOS 26C5035r HID service.
    spec = json.loads((sheng.parent / 'scripts/hid-event-service-26C5035r.json').read_text())
    require = api['require']
    require(spec['kernelcache_sha256'] == api['abi']['kernelcache_sha256'], 'sensor HID ABI mismatch')
    sdk = api.get('sdk') or os.environ.get('ICELAND_MACOS_SDK')
    require(sdk, 'Missing macOS SDK for sensor HID headers')
    types = out / 'IOKit/hid/IOHIDEventTypes.h'
    types.parent.mkdir(parents=True, exist_ok=True)
    words = ('EventType EventField EventOptionBits EventTimestampType BiometricEventType '
             'DigitizerTransducerType UnicodeEncodingType GenericGestureType MotionType '
             'MotionPath PowerType PowerSubType ProximityDetectionMask').split()
    types.write_text('#pragma once\n#include <stdint.h>\n' +
                     ''.join(f'typedef uint32_t IOHID{x};\n' for x in words) +
                     'typedef uint8_t IOHIDEventPhaseBits;\ntypedef double IOHIDFloat, IOHIDDouble;\n'
                     'enum { kIOHIDEventTypeNULL=0, kIOHIDEventTypeAmbientLightSensor=12 };\n'
                     'enum { kIOHIDEventOptionNone=0, kIOHIDEventOptionContinuousTime=1u<<23 };\n')
    obj = out / 'IcelandAlsHid.o'
    api['compile_cpp'](src / 'IcelandAlsHid.cpp', obj, (
        '-I', str(out), '-I', str(include),
        '-idirafter', str(Path(sdk) / 'System/Library/Frameworks/Kernel.framework/Versions/A/Headers'),
        '-idirafter', str(api['tree'] / '.cache/fakeroot/usr/include')))
    raw = obj.read_bytes()
    symbols = api['object_symbols'](raw)
    tables = [n for n, _, k in symbols if k != 1 and n.startswith('__ZTV') and '9MetaClassE' not in n]
    require(len(tables) == 1, 'Expected one ALS HID vtable')
    slide = api['slide']
    pure_target = api['pure_target']
    slots = [(int(t, 16), int(d, 16)) for t, d in spec['slots']]
    entries = api['object_vtable'](raw, symbols, tables[0], len(slots))
    bindings = {n: int(v, 16) + slide for n, v in spec['bindings'].items()}
    require(len(entries) == len(slots) and all(entries), 'Incomplete ALS HID vtable')
    for i, (name, word) in enumerate(entries):
        addr, div = slots[i]
        require(word >> 63 and (word >> 48 & 7) == 1 and (word >> 32 & 65535) == div, f'HID slot {i}')
        if '17IOHIDEventService' in name:
            require(addr != pure_target and bindings.setdefault(name, addr + slide) == addr + slide, name)
    for name, _, kind in symbols:
        if kind != 1 or name in bindings or '17IOHIDEventService' not in name:
            continue
        div = api['discriminator'](name[1:])
        matches = [addr for addr, d in slots if d == div]
        require(len(matches) == 1 and matches[0] != pure_target, name)
        bindings[name] = matches[0] + slide
    text = '.text\n.p2align 2\n'
    addresses = ''
    used = {n for n, _, k in symbols if k == 1}
    for name, addr in sorted(bindings.items()):
        if name not in used:
            continue
        if name in ('__ZN17IOHIDEventService10gMetaClassE', '__ZTV17IOHIDEventService'):
            addresses += f'.globl {name}\n.set {name}, {addr:#x}\n'
        else:
            addresses += f'.globl {name}.original\n.set {name}.original, {addr:#x}\n'
            text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    late = out / 'IcelandAlsHid.late.o'
    api['make_late'](api['objcopy'], obj, late, obj.stem + '.cpp')
    objs = [late]
    for name, data in [('als-bindings', text), ('als-addresses', addresses)]:
        asm = out / (name + '.S')
        asm.write_text(data)
        objs.append(asm.with_suffix('.o'))
        api['assemble'](asm, objs[-1])
    print(f'PASS verified {len(slots)} original ALS service slots')
    return objs


def build_sensors(src, sheng, out, registry, include, api):
    registry = Path(registry).resolve(strict=True)
    if registry.is_relative_to(src.resolve().parents[1]):
        raise ValueError('Keep private sensor material outside the source checkout')
    out.mkdir(parents=True, exist_ok=True)
    prepare_rpc(sheng, out)
    objs = hid_objects(src, sheng, out, include, api)
    api['assemble'](registry / 'IcelandRegistry.S', out / 'IcelandRegistry.o')
    flags = ('-I', str(out), '-I', str(src), '-I', str(registry), '-I', str(sheng))
    api['compile_c'](sheng / 'QcomQrtr.c', out / 'QcomQrtr.o', flags)
    api['compile_cpp'](src / 'IcelandSsc.cpp', out / 'IcelandSsc.o', flags)
    api['compile_cpp'](src / 'IcelandSensorDma.cpp', out / 'IcelandSensorDma.o', flags)
    return objs + [out / n for n in (
        'IcelandRegistry.o', 'QcomQrtr.o', 'IcelandSsc.o', 'IcelandSensorDma.o')]
