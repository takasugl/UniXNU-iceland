#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
r"""在 Mac 本地制作 OPD2513 首装目录，需要 Python 3.11+、OpenSSL 3+ 和管理员权限。

  sudo python3 -B scripts/installer/linux/prepare.py --images IMAGES \
      --board SIGNED_DIR --key PUBLIC_KEY --target /Volumes/USB

--images IMAGES 完全离线，只读使用已解密的 26C5035r 映像。
也可改用 --ipsw 文件或 --apple。从本地 IPSW 读取和从 Apple 按需下载两种
方式均需 macOS aea 和 ipsw 工具，解密 AEA 时需联网。缓存随制作结束删除。
SIGNED_DIR 仅提供板级组件和签名清单。
PUBLIC_KEY 为独立取得的受信任 Ed25519 发布公钥。请使用已挂载的私有存储卷，
支持单文件超过 17 GB，Mac 临时目录和目标卷均需足够空间。安装目录中
包含个人账户资料，请勿分享。此命令不格式化、不挂载 U 盘、不连接平板。
"""
import argparse
from contextlib import closing, contextmanager, redirect_stdout, redirect_stderr
import errno
import hashlib
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iceland_clean as clean
import iceland_firstboot as boot
import iceland_media as media
import iceland_probe as probe
import iceland_update as update
from iceland_layout import require
from unixnu import ipsw

NAME = 'Iceland-Install'
BACKUP = 'Iceland-Original'
RESERVE = 256 << 20  # The tablet needs 200 MiB for the original boot partitions and GPT.
APPLE = dict(url='https://updates.cdn-apple.com/2026FallSeed/53df7654-4865-4259-8dae-30177b76f104/'
                 'UniversalMac_27.3_26C5035r_Restore.ipsw',
             product='Mac17,11', version='27.3', build='26C5035r', device_class='k114cap', chip_id=24656, board_id=4)
IPSW_BYTES = 27206093542
MANIFEST = (36512180, 1809038, '58f18ab4195aef17c4d398bc8d9275b64f245730f637cea935343b4dfc2dff4a')
# BuildIdentity component, archive name, expanded and compressed sizes, SHA-256 of the extracted member.
MEMBERS = (
    ('OS', '141-22233-021.dmg.aea', 11408506880, 11408506880,
     'b7dbb5c6c3ee18ba43fcccb2e865aee008e4388f634bcfbd611b93bf9907d434'),
    ('Cryptex1,SystemOS', '141-22145-021.dmg.aea', 2483027968, 2483027968,
     '00f80636bede8b709d0f6342ebefef3ec25ac43b3db03e544f4ccf692ada736d'),
    ('Cryptex1,AppOS', '141-22106-021.dmg', 54525952, 33111538,
     '797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1'),
)


def _profile():
    import tomllib
    path = clean.layout.CORE / 'profiles/os/macos-27.3-26C5035r/profile.toml'
    profile = tomllib.loads(clean.layout.read_file(path, 1 << 20).decode())
    require(all(profile['ipsw'][key] == value for key, value in APPLE.items()) and
            [item['component'] for item in profile['userdata']['windows']] == [row[0] for row in MEMBERS] and
            all(profile['root'][row[0].lower() + '_image_sha256'] == row[3] for row in clean.WINDOWS),
            '上游系统配置与首装版本不一致')
    return dict(APPLE, sha256={name: digest for _, name, _, _, digest in MEMBERS})


@contextmanager
def _quiet(stage):
    # The standard upstream helpers may include local paths or AEA tool
    # stderr in diagnostics. Never echo those values to the terminal.
    try:
        with open(os.devnull, 'w') as sink, redirect_stdout(sink), redirect_stderr(sink):
            yield
    except Exception:
        raise ValueError(stage) from None


def _inspect_zip(stream):
    """Bound the manifest before Ipsw parses its plist. No extraction or key lookup here."""
    require(stream.seek(0, 2) == IPSW_BYTES, '系统包长度不匹配')
    with zipfile.ZipFile(stream) as archive:
        entries = [('BuildManifest.plist', *MANIFEST[:2])] + [row[1:4] for row in MEMBERS]
        for filename, size, compressed in entries:
            info = archive.getinfo(filename)
            require(archive.namelist().count(filename) == 1 and info.orig_filename == filename and
                    (info.file_size, info.compress_size) == (size, compressed) and
                    info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and not info.flag_bits & 1,
                    '系统包成员不匹配')
        require(hashlib.sha256(archive.read('BuildManifest.plist')).hexdigest() == MANIFEST[2],
                '系统包清单不匹配')


def _from_ipsw(work, local, apple, progress):
    info = work.lstat()
    require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077 and info.st_uid == os.geteuid(),
            '需要本机专用临时目录')
    require(type(apple) is bool and apple == (local is None), '请选择一个系统来源')
    scratch = work.resolve() / 'source'
    scratch.mkdir(mode=0o700)
    cache = scratch / 'ipsw' / APPLE['build']
    cache.mkdir(mode=0o700, parents=True)
    if apple:
        spec = APPLE['url']
    else:
        local = Path(local)
        require(clean._regular(local, IPSW_BYTES) == IPSW_BYTES and ipsw.expand(local.resolve()) == local.resolve(),
                '请使用本机的完整 26C5035r IPSW 文件')
        spec = str(local.resolve())
    progress('正在核对系统版本、BuildManifest 和三个映像成员…')
    with _quiet('系统包或配置不符，请检查 26C5035r 版本和来源'):
        ctx = SimpleNamespace(board={'ipsw': _profile()}, out_root=scratch)
        with closing(ipsw.RangeFile(spec) if apple else local.open('rb')) as stream:
            _inspect_zip(stream)
        source = ipsw.Ipsw(ctx, spec)
    with closing(source.stream), closing(source.zip):
        with _quiet('系统包标识或缓存目录异常'):
            require(source.cache == cache and cache.resolve() == cache and not any(cache.iterdir()),
                    'unexpected extraction cache')
            for component, name, size, compressed, _ in MEMBERS:
                require(source.info(component) == (name, size, compressed), 'wrong build identity')
        for component, name, size, _, digest in MEMBERS:
            progress(f'正在提取并校验 {component}…')
            with _quiet(f'{component} 源文件校验失败，请检查文件、网络或可用空间'):
                member = source.extract(component)
                require(member == cache / name and member.resolve() == member and
                        clean._regular(member, size) == size and ipsw.sha256_file(member) == digest,
                        'untrusted component')
        # Check every archive pin before invoking any AEA operation.
        for (component, *_), window in zip(MEMBERS, clean.WINDOWS, strict=True):
            progress(f'正在解出并核验 {window[0]} 映像…')
            with _quiet(f'{window[0]} 映像准备失败，请检查 ipsw、aea、网络和系统版本'):
                image = source.disk_image(component)
                require(image == cache / window[1] and image.resolve() == image, 'unexpected image path')
                clean._component(cache, window)
    return cache


def _owner(fd):
    try:
        clean._return_to_caller(fd)
    except OSError as exc:
        # Removable volumes such as exFAT may not implement Unix ownership.
        if exc.errno not in (errno.ENOTSUP, errno.EPERM):
            raise


def _write(directory, name, chunks):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, 'wb') as out:
        for chunk in chunks:
            require(out.write(chunk) == len(chunk), '安装文件写入不完整')
        out.flush()
        _owner(fd)
        os.fsync(fd)


def _blocks(folder, progress, message):
    for offset, data in media.root_blocks(folder):
        if offset % (512 << 20) == 0:
            progress(f'{message}  {offset * 100 // media.ROOT_SIZE}%')
        yield data


def prepare(images, board, key, target, *, progress=print, ipsw_path=None, apple=False, usb_id=None):
    """Build in local scratch space. Publish only new regular files, exclusively."""
    require(type(apple) is bool and sum((images is not None, ipsw_path is not None, apple)) == 1,
            '请选择一个系统来源')
    board, key, target = map(Path, (board, key, target))
    images = Path(images) if images is not None else None
    for folder in ((images, board, target) if images is not None else (board, target)):
        require(stat.S_ISDIR(folder.lstat().st_mode), '请选择已有目录，不能使用符号链接或设备')
    require(target.resolve() != Path('/') and not target.resolve().is_relative_to('/dev'),
            '目标应为已挂载的存储目录')
    require(stat.S_ISREG(key.lstat().st_mode) and not key.resolve().is_relative_to(board.resolve()),
            '请独立提供可信的发布公钥')
    destination = target / NAME
    initial = target.lstat()

    def same_usb():
        if usb_id is not None:
            from linux.install import usb_volume
            require(usb_volume(target) == usb_id, '安装盘已更换，已停止制作')

    same_usb()
    clean._new(destination)
    clean._new(target / BACKUP)
    progress('正在验证首装组件签名、维护镜像和内核…')
    raw, sig, parts = media.board(board, key)
    kit, template = parts['resident.img'], parts['template.bin']
    require(kit.startswith(b'ANDROID!'), '维护镜像格式不符')
    th = probe.digest(template)
    boot.verify_template(template, template_sha256=th, kit_size=len(kit), kit_sha256=probe.digest(kit))
    seed = boot.extract_seed(template, template_sha256=th)
    clean._unpack(seed)
    with tempfile.TemporaryDirectory(prefix='iceland-local-') as name:
        work = Path(name)
        size = media.ROOT_SIZE + sum(map(len, parts.values())) + clean.META_BYTES + clean.MAX_PRESENT + RESERVE
        extra = 0 if images is not None else sum(row[2] for row in MEMBERS + clean.WINDOWS)
        require(shutil.disk_usage(target).free >= size and
                shutil.disk_usage(work).free >= media.ROOT_SIZE + extra + (4 << 30),
                'Mac 临时目录或目标存储空间不足')
        if target.stat().st_dev == work.stat().st_dev:
            require(shutil.disk_usage(work).free >= size + media.ROOT_SIZE + extra + (1 << 30),
                    '临时目录和安装目录共用存储卷，剩余空间不足')
        if images is None:
            images = _from_ipsw(work, ipsw_path, apple, progress)
        base, private = work / 'base.dbr', work / 'private'
        base.write_bytes(seed)
        progress('正在组装和校验 macOS 27.3 系统…')
        clean.make_root(images, work / 'ROOT.img')
        progress('请在本机终端创建管理员，稍后将验证新建的 APFS 数据卷…')
        profile = clean.make_account(images, base, private)
        metadata = probe.regular(private / 'metadata.bin', clean.META_BYTES)
        present = probe.regular(private / 'present.bin', clean.MAX_PRESENT, exact=False)
        clean.validate(seed, clean.root_header(), metadata, present, expected=profile)

        # An unplugged drive must not redirect an in-flight copy to another
        # mount. Use the same new, open directory for every write. Write the
        # manifest last so an interrupted copy cannot look ready for install.
        same_usb()
        dest_fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(os.path.samestat(initial, os.fstat(dest_fd)), '目标存储卷已更换')
            clean._new(target / BACKUP)
            os.mkdir(NAME, 0o700, dir_fd=dest_fd)
            directory = os.open(NAME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dest_fd)
        finally:
            os.close(dest_fd)
        try:
            _write(directory, 'ROOT.img', _blocks(work, progress, '正在复制系统'))
            for component, data in (*parts.items(), ('metadata.bin', metadata), ('present.bin', present)):
                _write(directory, component, (data,))
            for _ in _blocks(destination, progress, '正在回读系统'):
                pass
            progress('正在回读并核对数据卷…')
            clean.validate(seed, clean.root_header(),
                           probe.regular(destination / 'metadata.bin', clean.META_BYTES),
                           probe.regular(destination / 'present.bin', clean.MAX_PRESENT, exact=False),
                           expected=profile)
            checksum = media.personal_digest(profile)
            _write(directory, 'personal.sha256', (checksum,))
            require(probe.regular(destination / 'personal.sha256', len(checksum)) == checksum,
                    '个人数据卷校验记录回读失败')
            _write(directory, 'manifest.sig', (sig,))
            _write(directory, 'manifest.json', (raw,))
            require(media.board(destination, key) == (raw, sig, parts) and
                    os.path.samestat(destination.lstat(), os.fstat(directory)), '安装组件回读不一致')
            require(shutil.disk_usage(target).free >= 200 << 20, '安装盘没有足够的原厂启动备份空间')
            _owner(directory)
            progress('请在平板上核对安装盘编号  ' + checksum[:10].decode().upper())
        finally:
            os.close(directory)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--images', type=Path, help='本地已解密映像目录，全程离线')
    source.add_argument('--ipsw', type=Path, help='本地 26C5035r IPSW，联网解密 AEA')
    source.add_argument('--apple', action='store_true', help='从 Apple 按需读取 26C5035r 并联网解密')
    parser.add_argument('--usb-id', help=argparse.SUPPRESS)
    for option in ('board', 'key', 'target'):
        parser.add_argument('--' + option, type=Path, required=True)
    args = parser.parse_args()
    try:
        require(sys.version_info >= (3, 11), '请使用 Python 3.11 或更高版本')
        require(sys.platform == 'darwin' and os.geteuid() == 0, '请在 Mac 上以管理员权限制作安装目录')
        if args.images is None:
            require(shutil.which('ipsw') and shutil.which('aea'), '此模式需要 ipsw 和 macOS aea 工具')
        path = prepare(args.images, args.board, args.key, args.target, ipsw_path=args.ipsw, apple=args.apple,
                       usb_id=args.usb_id,
                       progress=lambda text: print(text, flush=True))
    except (ValueError, OSError, struct.error, subprocess.SubprocessError, update.UpdateError) as exc:
        parser.error(f'制作未完成，请勿使用不完整的安装目录。{exc}')
    print(f'安装目录已回读验证，请妥善保管并安全弹出存储卷。\n{path}')


if __name__ == '__main__':
    main()
