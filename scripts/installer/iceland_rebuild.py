# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Iceland component recipe. No remote executable scripts or finished boot images.

The release signature authenticates the exact final bytes for the existing boot
chain. An independent signed recipe binds their manifest to reviewed components
and private inputs. A missing private input is never fetched from GitHub.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct

import iceland_components as components
import iceland_esp as esp
import iceland_firstboot as fb
import iceland_link as link
import iceland_update as up
from iceland_layout import require

LOCAL = Path('/opt/iceland-private')
M = 1 << 20
LIMITS = {'kernel.macho': 200*M, 'kernel.macho.adt': M, 'kernel.macho.gpuaddon': 96*M,
          'kernel.macho.trustcache': 24*M, 'scratch-data.img': 160*M, 'unixnu.toml': 4096,
          'BootShim': 288, 'UEFI.fd': 3*M, 'KernelCache': 192*M, 'loader.gz': M,
          'resident.img': 192*M, 'board.dtb': 262144}
INDEX_LIMIT = up.MAX_MANIFEST
PUBLIC = frozenset(('BootShim', 'unixnu.toml', 'kernel.macho', 'kernel.macho.adt'))
DESCRIPTORS = frozenset(('manifest.json', 'manifest.sig', 'recipe.json', 'recipe.sig'))


def names(kind):
    require(kind in ('first', 'boot'), 'unsupported assembly type')
    return set(esp.FILES) | {'BootShim', 'UEFI.fd', 'KernelCache'} | (
        {'loader.gz', 'resident.img'} if kind == 'first' else {'board.dtb'})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def index(parts):
    return {k: [len(v), digest(v)] for k, v in parts.items()}


def read_parts(folder, kind, *, subset=None):
    """Read an exact set from an owner-selected local directory. No path from a recipe."""
    allowed = names(kind)
    wanted = allowed if subset is None else set(subset)
    require(wanted and wanted <= allowed, 'unexpected input set')
    try:
        require(not folder.is_symlink() and folder.is_dir()
                and {p.name for p in folder.iterdir()} == wanted, '缺少本机专用组件或版本不匹配')
        result = {}
        for name in sorted(wanted):
            with up._regular(folder / name, LIMITS[name]) as stream:
                info = os.fstat(stream.fileno())
                require(info.st_nlink == 1 and stat.S_ISREG(info.st_mode), '组件存在额外链接')
                data = stream.read(info.st_size + 1)
                require(len(data) == info.st_size, '本地组件发生变化')
                result[name] = data
        return result
    except (OSError, up.UpdateError):
        raise ValueError('请检查本机专用组件，不能从网络补齐') from None


def document(kind, manifest, parts, public, *, legacy=False):
    doc = dict(schema='ICEPART1', repo=up.REPO, device='OPD2513', build='26C5035r',
               profile=up.PROFILE, kind=kind, legacy=legacy, manifest=digest(manifest),
               public=sorted(public), inputs=index(parts))
    validate(doc, kind, manifest)
    return up._canonical(doc)


def validate(doc, kind, manifest):
    target = dict(schema='ICEPART1', repo=up.REPO, device='OPD2513', build='26C5035r',
                  profile=up.PROFILE, kind=kind, manifest=digest(manifest))
    require(type(doc) is dict and set(doc) == set(target) | {'inputs', 'public', 'legacy'}
            and all(doc[k] == v for k, v in target.items())
            and type(doc['legacy']) is bool and (kind == 'boot' or not doc['legacy']),
            '组件清单与已签名版本不匹配')
    public = doc['public']
    require(type(public) is list and public and all(type(k) is str for k in public)
            and public == sorted(set(public)) and set(public) <= PUBLIC
            and not (doc['legacy'] and 'kernel.macho.adt' in public),
            '拒绝分发私有组件或混用新旧设备')
    require(type(doc['inputs']) is dict and doc['inputs'].keys() == names(kind), '组件列表不完整')
    for name, pair in doc['inputs'].items():
        require(type(pair) is list and len(pair) == 2 and type(pair[0]) is int
                and 0 < pair[0] <= LIMITS[name] and type(pair[1]) is str
                and re.fullmatch('[a-f0-9]{64}', pair[1]), '组件记录无效')
    return doc


def authenticate(raw, sig, kind, manifest, key):
    require(0 < len(raw) <= INDEX_LIMIT and len(sig) == 64, '组件清单长度不符')
    up._authenticate(raw, sig, key)
    doc = json.loads(raw, object_pairs_hook=up._unique)
    require(raw == up._canonical(doc), '非规范清单')
    return validate(doc, kind, manifest)


def payload_files(parts):
    files = {name: parts[name] for name in esp.FILES}
    files['kernel.macho'] = link.prelink(files['kernel.macho'], parts['KernelCache'])
    return files


def direct(packed, dtb):
    kernel = packed + dtb
    header = bytearray(4096)
    struct.pack_into('<8s9I', header, 0, b'ANDROID!', len(kernel), 0, 0, 1584, 0, 0, 0, 0, 4)
    struct.pack_into('<I', header, 1580, 4096)
    data = bytes(header) + kernel + bytes(4096 + (-len(kernel)) % 4096)
    require(len(data) <= up.LIMITS['boot'], '本地更新包过大')
    up._check_boot(io.BytesIO(data), len(data))
    return data


def assemble(parts, kind, *, legacy=False):
    """The same deterministic builder runs at the signing desk and on the tablet."""
    require(parts.keys() == names(kind) and type(legacy) is bool and (not legacy or kind == 'boot'),
            'invalid local assembly')
    files = payload_files(parts)
    packed = esp.pack(parts['BootShim'], parts['UEFI.fd'], files, first=not legacy)
    if kind == 'boot':
        return {'boot.img': direct(packed, parts['board.dtb'])}
    kit = parts['resident.img']
    template = fb.export_template(parts['loader.gz'], packed, kernel_sha256=digest(files['kernel.macho']),
                                  seed_sha256=digest(files['scratch-data.img']),
                                  kit_sha256=digest(kit), kit_size=len(kit))
    return {'template.bin': template, 'resident.img': kit}


def verify_output(kind, manifest, outputs):
    signed = json.loads(manifest, object_pairs_hook=up._unique)
    expected = signed['files'] if kind == 'first' else {'boot.img': [signed['size'], signed['sha256']]}
    require(index(outputs) == expected, '本地重建结果与签名不符，已停止')
    return outputs


def get_recipe(channel, kind, manifest, key, *, offline=None):
    def fetch(name, limit, exact=None):
        with up._source(up.REPO, channel, offline, name, limit, exact) as stream:
            return stream.read(limit + 1)
    try:
        raw = fetch('recipe.json', INDEX_LIMIT)
        require(0 < len(raw) <= INDEX_LIMIT and raw.startswith(b'{'), '组件清单格式不符')
        return authenticate(raw, fetch('recipe.sig', 64, 64), kind, manifest, key)
    except up._Unpublished:
        raise ValueError('缺少已签名的本地组装清单') from None


def rebuild(channel, kind, manifest, key, *, recipe=None, offline=None, local=None):
    require(offline is None or recipe is None, 'offline rebuild needs its own signed recipe')
    doc = (get_recipe(channel, kind, manifest, key, offline=offline) if recipe is None else
           validate(recipe, kind, manifest))
    if offline is not None:
        require({p.name for p in Path(offline).iterdir()} == DESCRIPTORS | set(doc['public']),
                'unexpected offline component')
    private = names(kind) - set(doc['public'])
    parts = read_parts(LOCAL / kind if local is None else local, kind, subset=private)
    require(index(parts) == {k: doc['inputs'][k] for k in private}, '本机组件版本不同，请勿改用整包')
    for name in doc['public']:
        size, expected = doc['inputs'][name]
        with up._source(up.REPO, channel, offline, name, size, size) as stream, io.BytesIO() as buf:
            require(up._digest(stream, size, buf) == expected, '下载组件校验失败')
            data = buf.getvalue()
        components.validate(name, data)
        parts[name] = data
    return verify_output(kind, manifest, assemble(parts, kind, legacy=doc['legacy']))
