#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Mac first-use assistant. Default is offline validation. No partition writer on the host."""

import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from linux import start
import iceland_media as media
import iceland_update as update
from iceland_layout import require


def inventory(folder, pin, destination):
    require(re.fullmatch(r"[0-9a-f]{64}", pin), "需要独立获得的首装清单 SHA-256")
    ram = folder / "ram"
    require(not folder.is_symlink() and folder.is_dir(), "请选择完整首装目录")
    files, report = start.check(ram, pin, first_install=True)
    _, ramdisk, _ = start._segments(files[start.KIT])
    entries = start._members(start._inflate(ramdisk))
    key_path = destination / "release.pub"
    key_path.write_bytes(entries["etc/iceland/update.pub"][1])
    require(
        hashlib.sha256(key_path.read_bytes()).hexdigest() == report_key(ram, pin), "首装环境的验证公钥已变化"
    )
    board = folder / "board"
    require(board.is_dir() and not board.is_symlink(), "缺少配套的签名驱动与启动菜单，尚不能制作安装盘")
    raw, sig, parts = media.board(board, key_path)
    kit = parts["resident.img"]
    media.boot.verify_template(
        parts["template.bin"],
        template_sha256=start.sha(parts["template.bin"]),
        kit_size=len(kit),
        kit_sha256=start.sha(kit),
    )
    seed = media.boot.extract_seed(parts["template.bin"], template_sha256=start.sha(parts["template.bin"]))
    media.clean._unpack(seed)
    return key_path, report


def report_key(ram, pin):
    import json

    raw = start._read(ram / "manifest.json", 65536)
    require(start.sha(raw) == pin, "首装清单已变化")
    return json.loads(raw, object_pairs_hook=update._unique)["sources"]["etc/iceland/update.pub"]


def usb_volume(path):
    require(
        path.is_absolute()
        and path.parent == Path("/Volumes")
        and stat.S_ISDIR(path.lstat().st_mode)
        and os.path.ismount(path),
        "请选择已挂载的独立 exFAT U 盘",
    )
    data = plistlib.loads(
        subprocess.check_output(["/usr/sbin/diskutil", "info", "-plist", str(path)], timeout=15)
    )
    require(
        data.get("Internal") is False
        and data.get("BusProtocol") == "USB"
        and data.get("MountPoint") == str(path)
        and str(data.get("FilesystemType", "")).lower() == "exfat"
        and data.get("Writable") is True,
        "仅支持外置可写的 USB exFAT 卷",
    )
    for filename in ("Iceland-Install", "Iceland-Original"):
        require(not os.path.lexists(path / filename), "此盘已有安装或备份目录，换一张空盘，旧备份请保留")
    require(shutil.disk_usage(path).free >= 19 << 30, "安装盘至少需要 19 GiB 剩余空间")
    node = data.get("DeviceIdentifier", "")
    require(re.fullmatch(r"disk[0-9]+s[0-9]+", node), "需要已分区的 USB 存储卷")
    # Check the local volume again across the privilege transition and before publishing.
    token = [path.stat().st_dev, node, data.get("DiskUUID", ""), data.get("VolumeUUID", "")]
    return hashlib.sha256(update._canonical(token)).hexdigest()


def wizard(args):
    with tempfile.TemporaryDirectory(prefix="iceland-wizard-") as tmp:
        key, report = inventory(args.folder, args.sha256, Path(tmp))
        if not args.usb:
            print("首装环境与配套驱动验证通过。未连接设备，未制作安装盘。")
            return
        require(
            sys.platform == "darwin" and os.geteuid() != 0 and sys.stdin.isatty(),
            "请在 Mac 的终端中以普通用户启动向导",
        )
        require(shutil.which("fastboot"), "请先安装 Android Platform Tools")
        volume = usb_volume(args.usb)
        if args.images:
            source = ["--images", args.images]
            print("将从本地系统组件制作个人安装盘。")
        elif args.ipsw:
            source = ["--ipsw", args.ipsw]
            print("将读取本地 IPSW，准备系统组件时仍需联网。")
        else:
            source = ["--apple"]
            print("制作时会从 Apple 获取系统文件。请保持网络畅通。")
        print("这一步只制作 U 盘，不会格式化。请为新系统设置独立的管理员账户。")
        if input("在 Mac 上按回车开始，输入其他内容取消。").strip():
            return
        subprocess.run(
            [
                "/usr/bin/sudo",
                sys.executable,
                "-B",
                HERE / "prepare.py",
                *source,
                "--key",
                key,
                "--board",
                args.folder / "board",
                "--target",
                args.usb,
                "--usb-id",
                volume,
            ],
            check=True,
        )
        print("请先安全弹出并取下 U 盘。把一台已解锁的原厂平板停在 Fastboot，用数据线连接。")
        print("临时启动后，请在平板上操作。确认安装将清空 Android 的应用、账户和文件。")
        if input("仅启动内存向导请输入 GO，其他输入结束。").strip() != "GO":
            return
        start.main(
            [
                str(args.folder / "ram"),
                "--manifest-sha256",
                report["manifest_sha256"],
                "--boot",
                "--first-install",
            ]
        )
        print("已发送两段临时引导。看到平板欢迎页后再拔线，连接刚制作的 U 盘。")


def drop(answer):
    """Finder quotes dropped paths for Terminal. Never evaluate the text as shell commands."""
    parts = shlex.split(answer)
    require(len(parts) == 1 and Path(parts[0]).is_absolute()
            and all(c.isprintable() for c in parts[0]), "请只拖入一项，然后按回车")
    return Path(parts[0])


def guided():
    require(sys.platform == "darwin" and sys.stdin.isatty() and os.geteuid() != 0,
            "请在 Mac 的终端中以普通用户启动向导")
    print("Iceland  ·  一加平板 3 Pro 首次安装助手")
    print("仅适用于原厂 512 GB 机型。已有双系统请使用维护入口。")
    print("先检查安装包。此时无需连接平板或 U 盘。")
    args = argparse.Namespace(
        folder=drop(input("将完整首装文件夹拖到这里，然后按回车  ")),
        sha256=input("粘贴从可信构建记录独立取得的 SHA-256  ").strip().lower(),
        usb=None, images=None, ipsw=None,
    )
    wizard(args)
    print("在平板上确认首装会清空 Android 个人数据。请提前另存并检查备份。")
    if input("如需制作私人安装盘，输入 1。按回车结束  ").strip() != "1":
        return
    args.usb = drop(input("将已挂载的 exFAT U 盘从 Finder 拖到这里  "))
    print("1  本机已解出的系统组件（离线）    2  本地 IPSW（需联网）    3  从 Apple 获取")
    choice = input("输入来源编号，按回车取消  ").strip()
    if choice == "1":
        args.images = drop(input("将系统组件所在的文件夹拖到这里  "))
    elif choice == "2":
        args.ipsw = drop(input("将 macOS 27.3 的 IPSW 拖到这里  "))
    elif choice != "3":
        return
    # Recheck everything after user interaction. Do not reuse a stale inventory.
    wizard(args)


def main():
    parser = argparse.ArgumentParser(description="Iceland 首次安装。省略 --usb 只做离线校验。")
    if sys.argv[1:] == ["--guided"]:
        try:
            guided()
        except (EOFError, KeyboardInterrupt):
            print("已取消。制作中途停止时，请勿使用未完成的安装盘。")
        except (OSError, ValueError, KeyError, update.UpdateError, subprocess.SubprocessError) as ex:
            parser.error(str(ex) if isinstance(ex, ValueError) else "安装包、工具或设备检查失败，已停止")
        return
    parser.add_argument("folder", type=Path, help="包含 ram 和 board 的完整本地目录")
    parser.add_argument("--sha256", required=True, help="独立获取的 RAM 清单 SHA-256")
    parser.add_argument("--usb", type=Path, help="制作到外置 exFAT U 盘，例如 /Volumes/ICELAND")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--images", type=Path, help="使用本地系统组件，跳过联网下载")
    sources.add_argument("--ipsw", type=Path, help="使用本地 IPSW，仍需联网准备组件")
    try:
        wizard(parser.parse_args())
    except (OSError, ValueError, KeyError, update.UpdateError, subprocess.SubprocessError) as ex:
        parser.error(str(ex) if isinstance(ex, ValueError) else "文件、工具或设备检查失败，已停止")


if __name__ == "__main__":
    main()
