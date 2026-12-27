#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 signed release reader. No device access, extraction or activation.

Private offline media consist of manifest.json, manifest.sig and a local image.
Online mode only retrieves authenticated recipes and reviewed components.
The caller pins the repo and public key separately, and supplies a trusted
monotonic version floor. check() authenticates only metadata. stage() copies
into a private new directory and publishes it atomically after all checks.
verify() rechecks a staged directory. Activation must compare the digest of
the actual installed bytes too, before committing any boot selection.
"""
import argparse
import base64
from contextlib import contextmanager
from functools import wraps
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

REPO = 'takasugl/UniXNU-iceland'
PUBLIC_KEY = '/etc/iceland/update.pub'
PROFILE = 'unixnu-300g-data-283g'
MIB = 1 << 20
LIMITS = {'boot': 68 * MIB, 'maintenance': 192 * MIB}
MAX_VERSION = (1 << 31) - 1
MAX_MANIFEST = 3000  # Fits the fixed on-disk per-slot authorization page.
ED25519_SPKI = bytes.fromhex('302a300506032b6570032100')
ASSET_HOSTS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com',
               'github-releases.githubusercontent.com'}
SHIM = 288
UEFI = 3 * MIB
ESP = 200 * MIB


class UpdateError(Exception):
    """The package cannot be trusted, downloaded or staged."""


class _Unpublished(Exception):
    pass


def _require(test, message):
    if not test:
        raise UpdateError(message)


def _errors(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (OSError, ValueError, TypeError, OverflowError, RecursionError,
                subprocess.SubprocessError, http.client.HTTPException, zlib.error,
                struct.error) as exc:
            raise UpdateError(f'{type(exc).__name__}: {exc}') from exc
    return wrapped


def _target(repo, kind, current):
    _require(isinstance(repo, str) and re.fullmatch(
        r'[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99}', repo)
        and '..' not in repo, 'expected exact GitHub owner/repository')
    _require(kind in LIMITS, 'unsupported update kind')
    _require(type(current) is int and 0 <= current <= MAX_VERSION, 'invalid version floor')
    return dict(schema=1, device='OPD2513', profile=PROFILE, repo=repo, kind=kind,
                file=kind + '.img')


def _validate(meta, repo, kind, current):
    fixed = _target(repo, kind, current)
    _require(type(meta) is dict and set(meta) == set(fixed) | {'version', 'size', 'sha256'},
             'unexpected manifest fields')
    for name, value in fixed.items():
        _require(type(meta[name]) is type(value) and meta[name] == value, f'wrong {name}')
    version, size, digest = meta['version'], meta['size'], meta['sha256']
    _require(type(version) is int and 0 < version <= MAX_VERSION, 'invalid version')
    _require(version >= current, 'downgrade rejected')
    _require(type(size) is int and 0 < size <= LIMITS[kind], 'invalid image size')
    if kind == 'boot':
        _require(size >= 3 * 4096 and size % 4096 == 0, 'invalid boot image alignment')
    _require(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest), 'invalid sha256')
    return meta


def _canonical(meta):
    # The bootloader reconstructs the same bytes from its selected slot.
    return (json.dumps(meta, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')


def _unique(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs), 'repeated manifest field')
    return obj


def _regular(path, limit, exact=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    stream = os.fdopen(os.open(path, flags), 'rb')
    try:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit and
                 (exact is None or info.st_size == exact), f'invalid file or length: {path}')
        return stream
    except BaseException:
        stream.close()
        raise


def _openssl(*args):
    proc = subprocess.run(['openssl', *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    _require(proc.returncode == 0, 'OpenSSL operation failed (check Ed25519 key or signature)')
    return proc.stdout


def _check_key(der):
    _require(len(der) == len(ED25519_SPKI) + 32 and der.startswith(ED25519_SPKI),
             'expected a pinned Ed25519 public key')
    return der


def _authenticate(raw, signature, public_key):
    _require(0 < len(raw) <= MAX_MANIFEST and len(signature) == 64, 'invalid signed envelope')
    with _regular(public_key, 4096) as stream:
        der = stream.read(4097)
    if der.startswith(b'-----BEGIN'):
        lines = der.strip().splitlines()
        _require(lines[0] == b'-----BEGIN PUBLIC KEY-----' and
                 lines[-1] == b'-----END PUBLIC KEY-----', 'invalid public key PEM')
        der = base64.b64decode(b''.join(lines[1:-1]), validate=True)
    with tempfile.TemporaryDirectory(prefix='iceland-verify-') as name:
        tmp = Path(name)
        (tmp / 'key.der').write_bytes(_check_key(der))
        (tmp / 'sig').write_bytes(signature)
        (tmp / 'manifest').write_bytes(raw)
        _openssl('pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', tmp / 'key.der',
                 '-rawin', '-in', tmp / 'manifest', '-sigfile', tmp / 'sig')


class _ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        _require(target.scheme == 'https' and target.netloc in ASSET_HOSTS,
                 'unexpected GitHub release redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@contextmanager
def _source(repo, kind, offline, name, limit, exact=None):
    if offline is not None:
        folder = Path(offline)
        _require(folder.is_dir() and not folder.is_symlink(), 'invalid offline directory')
        with _regular(folder / name, limit, exact) as src:
            yield src
        return
    import iceland_rebuild as rb
    _require(repo == REPO and re.fullmatch(r'(first(-[0-9a-f]{64})?|boot)', kind)
             and name in rb.PUBLIC | rb.DESCRIPTORS, 'network input is not an approved component')
    tag = kind if kind.startswith('first-') else kind + '-stable'
    url = f'https://github.com/{repo}/releases/download/opd2513-components-{tag}/{name}'
    request = urllib.request.Request(url, headers={'User-Agent': 'IcelandUpdater/0.2',
                                                   'Accept-Encoding': 'identity'})
    try:
        response = urllib.request.build_opener(_ReleaseRedirect()).open(request, timeout=20)
    except urllib.error.HTTPError as exc:
        exc.close()
        if name == 'manifest.json' and exc.code == 404 and exc.url == url:
            raise _Unpublished from exc
        raise UpdateError(f'HTTP {exc.code} for {name}') from exc
    with response as src:
        _require(src.status == 200 and src.headers.get('Content-Encoding', 'identity') == 'identity',
                 f'invalid HTTP response for {name}')
        lengths = src.headers.get_all('Content-Length', [])
        if lengths:
            _require(len(lengths) == 1 and re.fullmatch(r'[0-9]{1,10}', lengths[0]) and
                     0 < int(lengths[0]) <= limit and (exact is None or int(lengths[0]) == exact)
                     and 'Transfer-Encoding' not in src.headers, f'invalid HTTP length for {name}')
        yield src


def _manifest(repo, kind, current, public_key, offline):
    with _source(repo, kind, offline, 'manifest.json', MAX_MANIFEST) as src:
        raw = src.read(MAX_MANIFEST + 1)
    _require(0 < len(raw) <= MAX_MANIFEST, 'invalid manifest length')
    with _source(repo, kind, offline, 'manifest.sig', 64, 64) as src:
        sig = src.read(65)
    _require(len(sig) == 64, 'invalid signature length')
    _authenticate(raw, sig, public_key)
    meta = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    _validate(meta, repo, kind, current)
    _require(raw == _canonical(meta), 'noncanonical manifest serialization')
    return meta, raw, sig


def _check_boot(src, size):
    """Validate the board's direct-boot container after authenticating the bytes."""
    src.seek(0)
    header = src.read(4096)
    kernel, = struct.unpack_from('<I', header, 8)
    _require(header[:8] == b'ANDROID!' and struct.unpack_from('<8I', header, 12) ==
             (0, 0, 1584, 0, 0, 0, 0, 4) and not any(header[44:1580]) and
             struct.unpack_from('<I', header, 1580)[0] == 4096 and not any(header[1584:]) and
             kernel >= 64 and size == 8192 + ((kernel + 4095) & ~4095), 'invalid Android v4 boot header')
    # Bound memory even if a signed build contains a corrupt gzip stream.
    z = zlib.decompressobj(31)
    remaining, expanded = kernel, 0
    total = SHIM + UEFI + ESP
    head = bytearray()
    while remaining and not z.eof:
        chunk = src.read(min(remaining, MIB))
        _require(chunk, 'truncated kernel')
        if remaining == kernel:
            _require(chunk[:4] == b'\x1f\x8b\x08\0', 'unsupported gzip header')
        remaining -= len(chunk)
        while chunk and not z.eof:
            block = z.decompress(chunk, MIB)
            expanded += len(block)
            _require(expanded <= total, 'oversized boot payload')
            need = SHIM + UEFI + 512 - len(head)
            if need:
                head.extend(block[:need])
            chunk = z.unconsumed_tail
    _require(z.eof and expanded == total and 40 <= len(z.unused_data) + remaining <= 262144,
             'incorrect boot payload length')
    dtb = z.unused_data + src.read(remaining)
    magic, length = struct.unpack_from('>II', dtb)
    _require(magic == 0xd00dfeed and length == len(dtb) and
             b'oneplus,opd2513\0' in dtb and b'oneplus,iceland\0' in dtb, 'wrong device tree')
    _require(struct.unpack_from('<QQ', head, 8) == (0xa7100000, total) and
             head[56:60] == b'ARM\x64' and head[SHIM+40:SHIM+44] == b'_FVH' and
             struct.unpack_from('<Q', head, SHIM+32)[0] == UEFI, 'wrong BootShim or UEFI')
    fat = head[SHIM+UEFI:]
    _require(fat[71:90] == b'ICELANDESP FAT32   ' and fat[510:512] == b'\x55\xaa' and
             struct.unpack_from('<H', fat, 11)[0] == 512 and
             struct.unpack_from('<I', fat, 32)[0] * 512 == ESP, 'wrong Iceland ESP')
    tail = src.read(8193)
    _require(len(tail) == size - kernel - 4096 and not any(tail), 'invalid boot padding')


def _digest(src, size, out=None):
    digest = hashlib.sha256()
    left = size
    deadline = time.monotonic() + 900
    while left:
        _require(time.monotonic() < deadline, 'download timed out')
        data = src.read(min(left, MIB))
        _require(data, 'truncated image')
        if out is not None:
            out.write(data)
        digest.update(data)
        left -= len(data)
    _require(not src.read(1), 'oversized image')
    return digest.hexdigest()


def _sync(stream):
    stream.flush()
    os.fsync(stream.fileno())


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(folder, name, data):
    with (folder / name).open('xb') as stream:
        stream.write(data)
        _sync(stream)


def _result(meta, status, folder):
    return dict(meta, status=status, directory=str(folder), path=str(folder / meta['file']))


def _get(current, public_key, kind, repo, offline, dest, expected_sha256):
    _target(repo, kind, current)
    try:
        meta, raw, sig = _manifest(repo, kind, current, public_key, offline)
    except _Unpublished:
        return dict(status='unpublished', repo=repo, kind=kind, version=None,
                    size=None, sha256=None, file=None)
    if expected_sha256 is not None:
        _require(meta['sha256'] == expected_sha256, 'release changed since check')
    recipe = None
    if offline is None and meta['version'] > current:
        import iceland_rebuild as rb
        recipe = rb.get_recipe(kind, kind, raw, public_key)
    if meta['version'] == current or dest is None:
        return dict(meta, status='current' if meta['version'] == current else 'available')
    base = Path(dest).absolute()
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = base.lstat()
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
             not info.st_mode & 0o022, 'unsafe staging directory')
    tmp = Path(tempfile.mkdtemp(prefix='.partial-', dir=base))
    try:
        if offline is None:
            import io
            local = rb.rebuild(kind, kind, raw, public_key, recipe=recipe)
            source = io.BytesIO(local[meta['file']])
        else:
            source = _source(repo, kind, offline, meta['file'], meta['size'], meta['size'])
        with source as src:
            with (tmp / meta['file']).open('x+b') as out:
                _require(_digest(src, meta['size'], out) == meta['sha256'], 'image sha256 mismatch')
                _sync(out)
                if kind == 'boot':
                    _check_boot(out, meta['size'])
        _write(tmp, 'manifest.json', raw)
        _write(tmp, 'manifest.sig', sig)
        _sync_dir(tmp)
        final = base / f"{kind}-{meta['version']}-{tmp.name[len('.partial-'):]}"
        tmp.rename(final)
        _sync_dir(base)
        return _result(meta, 'staged', final)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@_errors
def check(*, current, public_key=PUBLIC_KEY, kind='boot', repo=REPO, offline=None):
    """Verify the manifest, without downloading the image or changing any settings."""
    return _get(current, public_key, kind, repo, offline, None, None)


@_errors
def stage(dest, *, current, public_key=PUBLIC_KEY, kind='boot', repo=REPO,
          offline=None, expected_sha256=None):
    """Return a usable path only for a newly staged, strictly newer release."""
    _require(dest is not None, 'missing staging directory')
    return _get(current, public_key, kind, repo, offline, dest, expected_sha256)


@_errors
def verify(directory, *, current, public_key=PUBLIC_KEY, kind='boot', repo=REPO,
           expected_sha256=None):
    """Re-read a trusted private staging directory immediately before activation."""
    _require(directory is not None, 'missing verification directory')
    meta, _, _ = _manifest(repo, kind, current, public_key, directory)
    _require(meta['version'] > current, 'version is already installed')
    if expected_sha256 is not None:
        _require(meta['sha256'] == expected_sha256, 'release changed since check')
    folder = Path(directory).absolute()
    with _regular(folder / meta['file'], meta['size'], meta['size']) as src:
        _require(_digest(src, meta['size']) == meta['sha256'], 'image sha256 mismatch')
        if kind == 'boot':
            _check_boot(src, meta['size'])
    return _result(meta, 'verified', folder)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check', 'stage', 'verify'))
    parser.add_argument('directory', nargs='?', help='required for stage and verify')
    parser.add_argument('--current', type=int, required=True)
    parser.add_argument('--repo', default=REPO)
    parser.add_argument('--kind', choices=LIMITS, default='boot')
    parser.add_argument('--public-key', default=PUBLIC_KEY)
    parser.add_argument('--offline', help='read an offline release directory instead of GitHub')
    args = vars(parser.parse_args())
    action, directory = args.pop('action'), args.pop('directory')
    if bool(directory) != (action != 'check'):
        parser.error('specify a directory only for stage and verify')
    if action == 'verify' and args.pop('offline'):
        parser.error('verify takes a directory directly')
    try:
        result = check(**args) if action == 'check' else (
            stage(directory, **args) if action == 'stage' else verify(directory, **args))
        print(json.dumps(result))
    except UpdateError as exc:
        print(json.dumps({'status': 'error', 'message': str(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
