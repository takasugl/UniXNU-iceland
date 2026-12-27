# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Prepare OPD2513 SHNGROOT from Apple's pinned 26C5035r IPSW on the Linux tablet.

The external apple_aea.py is packaged separately from the Pad 2 Pro installer
(revision 99d7077fe9ae0889d7c428395dc91a27b5b6fb83). Its public API handles
Apple archives. No keys, account information or local paths belong in logs.
"""
import ctypes
import fcntl
import hashlib
import http.client
import os
from pathlib import Path
import runpy
import ssl
import stat
import struct
import time
import urllib.request
import zlib

import iceland_clean as clean
import iceland_media as media
from iceland_layout import require

HELPER = Path(__file__).with_name('apple_aea.py')
HELPER_SHA = 'b3ea90c9c121002271b3b4eb1cccb1f66e63304293286ca90ed4638e10fdb7b5'
URL = ('https://updates.cdn-apple.com/2026FallSeed/53df7654-4865-4259-8dae-30177b76f104/'
       'UniversalMac_27.3_26C5035r_Restore.ipsw')
IPSW_BYTES = 27206093542
STEP = 8 << 20
# Offsets start at actual ZIP payload bytes, excluding the local headers.
# SHA-256 covers each *compressed* range. clean.WINDOWS pins the plain images.
RANGES = (
    ('BuildManifest.plist', 25403712344, 1809038, '46e41dd1f368a0946b460cbcc4a42ccb12fde251b307dca3707191835ae5c722'),
    ('141-22233-021.dmg.aea', 4790822099, 11408506880, 'b7dbb5c6c3ee18ba43fcccb2e865aee008e4388f634bcfbd611b93bf9907d434'),
    ('141-22145-021.dmg.aea', 2005804121, 2483027968, '00f80636bede8b709d0f6342ebefef3ec25ac43b3db03e544f4ccf692ada736d'),
    ('141-22106-021.dmg', 1972692512, 33111538, '3475f3eec5982adb06139263b91b4536b84875d44707c5909ddae5b240e0a965'),
)


def _context():
    try:
        info = HELPER.lstat()
        # The unprivileged chroot smoke test precedes cpio --owner=0:0.
        # On the tablet only a root-owned packaged helper is acceptable.
        owner = 0 if os.geteuid() == 0 else Path(__file__).lstat().st_uid
        require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022
                and 0 < info.st_size <= 256 << 10 and hashlib.sha256(HELPER.read_bytes()).hexdigest() == HELPER_SHA,
                '安装组件版本不匹配')
        api = runpy.run_path(str(HELPER))
        require(all(callable(api.get(name)) for name in
                    ('official', 'AppleRedirect', 'metadata', 'fcs_key_pem', 'archive_key', 'decrypt')),
                '安装组件接口不完整')
        lib = ctypes.CDLL('liblzfse.so.1')
        require(lib.lzfse_decode_buffer and lib.lzfse_decode_scratch_size, '缺少 LZFSE')
        tls = ssl.create_default_context()
        require(tls.cert_store_stats()['x509_ca'] > 0, '未安装根证书')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), api['AppleRedirect'](),
                                             urllib.request.HTTPSHandler(context=tls))
        return api, opener.open
    except Exception:
        raise ValueError('系统下载组件检查失败，请检查安装包、LZFSE 和根证书') from None


def preflight():
    """Offline dependency check. Never contacts Apple or opens a device."""
    _context()


def _range(context, start, size):
    api, request = context
    end = start + size - 1
    require(0 < size <= STEP and 0 <= start <= end < IPSW_BYTES, '系统包范围无效')
    for attempt in range(3):
        try:
            req = urllib.request.Request(api['official'](URL), headers={
                'Range': f'bytes={start}-{end}', 'Accept-Encoding': 'identity'})
            with request(req, timeout=45) as response:
                api['official'](response.geturl())
                fields = response.headers
                require(response.status == 206 and
                        fields.get_all('Content-Range') == [f'bytes {start}-{end}/{IPSW_BYTES}'] and
                        fields.get_all('Content-Length') == [str(size)] and
                        fields.get_all('Content-Encoding') in (None, ['identity']) and
                        fields.get_all('Transfer-Encoding') is None, '系统包范围响应不匹配')
                data = response.read(size + 1)
                require(len(data) == size, '系统包片段长度不符')
                return data
        except (OSError, http.client.HTTPException):
            if attempt < 2:
                time.sleep(1 << attempt)
        except Exception:
            raise ValueError('Apple 下载源或返回内容不匹配') from None
    raise ValueError('无法下载 macOS，请检查网络和系统时间后重试')


def check_source(progress):
    """Verify the actual CDN, Range support and exact build before erase confirmation."""
    context = _context()
    progress('正在检查 Apple 下载源和 macOS 27.3 版本…')
    _, start, size, expected = RANGES[0]
    require(hashlib.sha256(_range(context, start, size)).hexdigest() == expected, 'Apple 系统清单校验失败')


def _owned(info, *, directory=False):
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    require(valid and info.st_uid == os.geteuid() and not info.st_mode & 0o077, '需要独立、安全的安装缓存')


def _download(context, cache, spec, progress):
    name, start, size, expected = spec
    path = cache / name
    if os.path.lexists(path):
        _owned(path.lstat())
    flags = os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), 'r+b') as stream:
        info = os.fstat(stream.fileno())
        _owned(info)
        require(info.st_size <= size, '安装缓存长度异常')
        # Resume only complete ranges. On interruption the last write can be partial.
        done = size if info.st_size == size else info.st_size // STEP * STEP
        stream.truncate(done)
        stream.seek(done)
        while done < size:
            if done % (64 << 20) == 0 or done == info.st_size:
                progress(f'正在下载 {name}  {done * 100 // size}%')
            block = _range(context, start + done, min(size - done, STEP))
            require(stream.write(block) == len(block), '系统文件写入不完整')
            done += len(block)
            if done == size or done % (64 << 20) == 0:
                stream.flush()
                os.fsync(stream.fileno())
        # Recheck bytes on disk, including the entire resumed prefix, before
        # giving any archive to the external module.
        progress(f'正在校验 {name}…')
        stream.seek(0)
        digest = hashlib.sha256()
        for pos in range(0, size, STEP):
            count = min(STEP, size - pos)
            data = stream.read(count)
            require(len(data) == count, '系统缓存读取中断')
            digest.update(data)
        if stream.read(1) or digest.hexdigest() != expected:
            stream.truncate(0)
            os.fsync(stream.fileno())
            raise ValueError('系统缓存校验失败，请重试下载')
    return path


def _archive(context, source, target, offset, label, progress):
    api, request = context
    last = -1

    def report(done, total):
        nonlocal last
        percent = done * 100 // total
        if percent > last:
            progress(f'正在准备 {label}  {percent}%')
            last = percent

    try:
        _, _, values = api['metadata'](source)
        pem = api['fcs_key_pem'](values, opener=request)
        key = api['archive_key'](values, pem)
        return api['decrypt'](source, target, key, offset=offset, progress=report,
                              workers=min(4, os.cpu_count() or 1))
    except Exception:
        raise ValueError(f'{label} 映像准备失败，请检查 Apple 服务、网络和可用空间') from None


def _app(source, target, offset, limit):
    """The App member is raw ZIP DEFLATE. Bound expanded output to this window."""
    digest = hashlib.sha256()
    decoder = zlib.decompressobj(-15)
    done = 0
    with source.open('rb') as src, target.open('r+b') as out:
        out.seek(offset)
        while chunk := src.read(STEP):
            while True:
                limit_now = min(STEP, limit - done + 1)
                try:
                    data = decoder.decompress(chunk, limit_now)
                except zlib.error:
                    raise ValueError('App 压缩内容损坏') from None
                chunk = decoder.unconsumed_tail
                done += len(data)
                require(done <= limit and not decoder.unused_data, 'App 数据超出范围')
                require(out.write(data) == len(data), 'App 映像写入不完整')
                digest.update(data)
                # A single match may exceed one output buffer and leave
                # pending bytes even when the last input byte was consumed.
                if not chunk and (decoder.eof or len(data) < limit_now):
                    break
    require(decoder.eof, 'App 数据不完整')
    return done, digest.hexdigest()


def _verify(folder, progress):
    _owned((folder / 'ROOT.img').lstat())
    for offset, _ in media.root_blocks(folder):
        if offset % (512 << 20) == 0:
            progress(f'正在复核系统映像  {offset * 100 // media.ROOT_SIZE}%')


def _assemble(context, sources, target, progress):
    header = clean.root_header()
    with os.fdopen(os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600), 'w+b') as out:
        out.truncate(media.ROOT_SIZE)
        require(out.write(header) == len(header), '系统映像头写入失败')
        out.flush()
        for i, (window, source) in enumerate(zip(clean.WINDOWS, sources, strict=True)):
            label, _, length, expected = window
            offset, size = struct.unpack_from('<QQ', header, 24 + 128 * i + 32)
            require(size == length and len(header) <= offset <= media.ROOT_SIZE - length, '系统映像布局错误')
            progress(f'正在准备 {label}…')
            if label == 'App':
                result = _app(source, target, offset, size)
            else:
                result = _archive(context, source, target, offset, label, progress)
            require(result == (size, expected), f'{label} 映像校验失败')
        os.fsync(out.fileno())
    _verify(target.parent, progress)


def prepare(work, progress):
    """Return a complete verified ROOT.img. Preserve downloads across interrupted attempts."""
    work = Path(work)
    info = work.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
            '需要可信的安装目录')
    cache = work / '.apple-26C5035r'
    cache.mkdir(mode=0o700, exist_ok=True)
    _owned(cache.lstat(), directory=True)
    target, root = cache / 'ROOT.img', work / 'ROOT.img'
    lock = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Clean an interrupted assembly, including a crash immediately after publication.
        if os.path.lexists(target):
            stale = target.lstat()
            if stale.st_nlink == 2 and stat.S_ISREG(stale.st_mode) and os.path.lexists(root):
                require(os.path.samestat(stale, root.lstat()), '临时映像链接异常')
            else:
                _owned(stale)
            target.unlink()
        if os.path.lexists(root):
            _verify(work, progress)
            return root
        context = _context()
        paths = [_download(context, cache, spec, progress) for spec in RANGES]
        try:
            _assemble(context, paths[1:], target, progress)
            os.link(target, root)
        finally:
            target.unlink(missing_ok=True)
        return root
    finally:
        os.close(lock)
