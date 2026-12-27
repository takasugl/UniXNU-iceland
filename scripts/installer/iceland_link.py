# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the kernel collection locally from a native kernel and the owner's OS cache.
No build code, arguments, import paths or tools are selected by a downloaded recipe.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tomllib

from iceland_layout import CORE, require

CACHE = 'd1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9'
PROFILE = 'profiles/os/macos-27.3-26C5035r/profile.toml'
CONFIG = '944e77e4b207151ab4b6a20fb174f8d537178eada54884378ace39bc01da2225'
TOOLS = 'kits/XnuPrelink'
FIXTURE = 'fixtures/fileset-26C5035r-symbols.json'
SYMBOLS = '90cedab8cba99c7abdef1cc2739312d3016187206656391b8c1a456e5cdb6fd3'
MODULES = ('emit_prelink', 'fileset_emit', 'fileset_layout', 'fileset_match', 'fileset_names',
           'fileset_segmented', 'fileset_shape', 'kc_image', 'native_prelink')
TOOLSET = '829797cba8ad50ca82ff6d7fc41b217b45fcddb82b4fbd3dd76accbea643bf67'


def sources(core=CORE):
    files = {name + '.py': (core / TOOLS / (name + '.py')).read_bytes() for name in MODULES}
    index = b''.join(k.encode() + b'\0' + hashlib.sha256(v).digest() for k, v in files.items())
    config = (core / PROFILE).read_bytes()
    require(hashlib.sha256(index).hexdigest() == TOOLSET and hashlib.sha256(config).hexdigest() == CONFIG,
            '本地 UniXNU 工具或系统配置版本不符')
    files[FIXTURE] = (core / TOOLS / FIXTURE).read_bytes()
    require(hashlib.sha256(files[FIXTURE]).hexdigest() == SYMBOLS, '缺少本版内核符号配置')
    return files, config


def prelink(native, cache):
    require(len(native) >= 32 and struct.unpack_from('<II4xI', native) == (0xfeedfacf, 0x100000c, 2),
            '需要独立 arm64 内核，拒绝已链接的内核集合')
    require(hashlib.sha256(cache).hexdigest() == CACHE, '本地系统内核缓存与 26C5035r 不匹配')
    files, config = sources()
    spec = tomllib.loads(config.decode())['kernel']['prelink']
    require(spec['kernelcache_sha256'] == CACHE, '系统版本不符')
    with tempfile.TemporaryDirectory(prefix='iceland-link-') as tmp:
        root = Path(tmp)
        (root / 'fixtures').mkdir()
        for name, data in {**files, 'native': native, 'cache': cache}.items():
            (root / name).write_bytes(data)
        # The only import directory is a fresh private folder of pinned sources.
        command = [sys.executable, '-E', '-s', '-B', 'emit_prelink.py', '--kernel', 'native',
                   '--prelinked', 'cache', '--slide=0', '--output', 'linked.macho']
        for name in spec['roots']:
            command.extend(['--root', name])
        command.extend(['--early-security-init', spec['early_security_init'],
                        '--root', '!com.apple.driver.AppleCredentialManager'])
        result = subprocess.run(command, cwd=root, capture_output=True, stdin=subprocess.DEVNULL,
                                env={'PATH': '/usr/bin:/bin', 'TMPDIR': tmp}, timeout=900)
        require(result.returncode == 0, '本机内核集合链接失败，未生成安装包')
        report = json.loads((root / 'linked.json').read_bytes())
        payload = (root / 'linked.macho').read_bytes()
        require(report['format'] == 'MH_FILESET' and report['mapping_complete'] is True
                and not report['missing'] and not report['stubbed'] and not report['allow_missing']
                and report['candidate_sha256'] == hashlib.sha256(payload).hexdigest()
                and struct.unpack_from('<II4xI', payload) == (0xfeedfacf, 0x100000c, 12),
                '本机内核集合不完整')
        return payload
