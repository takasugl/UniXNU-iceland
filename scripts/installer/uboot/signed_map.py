# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only verification of a detached VerifiedRoot envelope for ICEMAP01.

The caller must independently provision the public anchor, exact generation
and installation UUID. A valid map still needs the content, checkpoint and
freshness checks. This module neither opens storage nor authorizes a mount.
"""
import ctypes as c
import functools
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import uuid

UBOOT = Path(__file__).resolve().parent
KIT = Path(os.environ.get('UNIXNU_ROOT', UBOOT.parents[3] / 'UniXNU')) / 'kits/VerifiedRoot'
MAX_MAP = 240 + (32 << 20)
SOURCES = {
    KIT / 'include/verified_root.h': 'f2adaf66667c291123b850564a778db1618f96cd8d5b3c0122ac7d9c3882da9b',
    KIT / 'src/verified_root.c': '9f61a30277c28eec8d11b4ac088275389917894349bb18e2cf09f697eec1e1e3',
    KIT / 'tests/openssl_provider.c': '06e3371366d92e5fe6723d7a5e7bcfaf5cb1a93437bc1c27451af45da389344f',
    UBOOT / 'IcelandVolumeMap.h': 'b0bd34ca605defa10d379633d24f78f7452b092f33d860b28328a60ec1c107e5',
}

# Reuse the board's full range and identity checks. The verifier callback
# compares the complete map against the authenticated header's image digest.
BRIDGE = r'''
#include <openssl/evp.h>
#include "IcelandVolumeMap.h"
static bool digest(void *expected, const uint8_t *p, size_t n) {
    uint8_t actual[EVP_MAX_MD_SIZE];
    unsigned used = 0;
    return EVP_Digest(p, n, actual, &used, EVP_sha256(), nullptr) == 1 &&
           used == 32 && !memcmp(actual, expected, 32);
}
extern "C" int iceland_map_valid(const uint8_t *p, size_t n, uint8_t *expected) {
    iceland_volume::VolumeMap map;
    return expected && map.load(p, n, digest, expected);
}
'''


class _View(c.Structure):
    _fields_ = [('hashes', c.c_void_p), ('image_bytes', c.c_uint64), ('block_count', c.c_uint64),
                ('generation', c.c_uint64), ('volume_uuid', c.c_uint8 * 16), ('image_sha256', c.c_uint8 * 32)]


def _pinned(path, expected):
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= 65536:
        raise ValueError('expected a bounded regular source file')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not os.path.samestat(meta, os.fstat(fd)):
            raise ValueError('source replaced')
        data = os.pread(fd, meta.st_size+1, 0)
        if len(data) != meta.st_size or hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('source digest mismatch for ' + path.name)
        return data
    finally:
        os.close(fd)


@functools.cache
def _native():
    # Only the checked bytes enter the private build. No paths from the
    # signed or unsigned inputs participate in compilation or library loading.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for path, pin in SOURCES.items():
            (root / path.name).write_bytes(_pinned(path, pin))
        (root / 'bridge.cpp').write_text(BRIDGE)

        def package(var):
            return subprocess.check_output(['pkg-config', '--variable=' + var, 'libcrypto'],
                                           text=True, cwd=root, timeout=15).strip()

        common = ['-Wall', '-Wextra', '-Werror', '-fPIC', '-O2', '-I', package('includedir')]
        library = root / 'verified-root.so'
        shared = '-dynamiclib' if sys.platform == 'darwin' else '-shared'
        subprocess.run(['cc', '-std=c11', *common, '-c', 'verified_root.c', 'openssl_provider.c'],
                       check=True, cwd=root, timeout=60)
        subprocess.run(['c++', '-std=c++17', *common, '-fno-rtti', '-fno-exceptions', shared,
                        'bridge.cpp', 'verified_root.o', 'openssl_provider.o',
                        '-L', package('libdir'), '-lcrypto', '-o', library],
                       check=True, cwd=root, timeout=60)
        lib = c.CDLL(str(library))
    lib.vr_host_open.argtypes = [c.c_void_p, c.c_size_t, c.c_void_p, c.c_uint64, c.POINTER(_View)]
    lib.vr_host_block.argtypes = [c.POINTER(_View), c.c_uint64, c.c_void_p, c.c_size_t]
    lib.iceland_map_valid.argtypes = [c.c_void_p, c.c_size_t, c.c_void_p]
    lib.vr_host_open.restype = lib.vr_host_block.restype = lib.iceland_map_valid.restype = c.c_int
    return lib


def verify(raw: bytes, manifest: bytes, anchor: bytes, generation: int, identity: uuid.UUID) -> bytes:
    """Return the 48-byte map pin only on success. No unsigned fallback."""
    if any(type(x) is not bytes for x in (raw, manifest, anchor)):
        raise ValueError('expected immutable input bytes')
    if type(generation) is not int or not 0 < generation < 1 << 64:
        raise ValueError('expected a nonzero uint64 generation')
    if type(identity) is not uuid.UUID or not identity.int:
        raise ValueError('expected a nonzero installation UUID')
    if not 272 <= len(raw) <= MAX_MAP or len(raw) % 16 or raw[:8] != b'ICEMAP01':
        raise ValueError('invalid ICEMAP01 framing')
    count = (len(raw) + 4095) // 4096
    if len(anchor) != 395 or len(manifest) != 544 + 32*count:
        raise ValueError('invalid anchor or envelope length')

    lib = _native()
    # The returned view borrows its hash table from envelope until the last block.
    envelope, key, view = c.create_string_buffer(manifest), c.create_string_buffer(anchor), _View()
    if lib.vr_host_open(envelope, len(manifest), key, generation, c.byref(view)):
        raise ValueError('VerifiedRoot rejected the signed envelope')
    if (not view.hashes or view.generation != generation or bytes(view.volume_uuid) != identity.bytes
            or view.image_bytes != len(raw) or view.block_count != count):
        raise ValueError('signed map metadata mismatch')
    for index in range(count):
        block = raw[index*4096:(index+1)*4096]
        if lib.vr_host_block(c.byref(view), index, block, len(block)):
            raise ValueError(f'VerifiedRoot rejected block {index}')
    if lib.iceland_map_valid(raw, len(raw), view.image_sha256) != 1:
        raise ValueError('signed image digest or ICEMAP01 structure mismatch')
    return hashlib.sha384(raw).digest()
