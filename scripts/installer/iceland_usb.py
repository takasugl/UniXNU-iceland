# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Only explicit button presses can mount an independent, single USB volume."""

import os
from pathlib import Path
import re
import stat
import subprocess as sp
from contextlib import contextmanager

from iceland_layout import require


def choose_volume(candidates, *, install):
    # A normal Mac GUID disk often has both a FAT EFI partition and an exFAT data partition.
    if install:
        matches = [row for row in candidates if row[2] == "exfat"]
        require(len(matches) == 1, "请只连接一个带 exFAT 分区的安装 U 盘")
        return matches[0]
    require(len(candidates) == 1, "请接入只有一个可用分区的 U 盘，支持 FAT32、exFAT 或 ext4")
    return candidates[0]


def external(*, install=False):
    candidates = []
    mounts = {line.split()[2] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
    for p in Path("/sys/class/block").iterdir():
        dev = p.resolve(strict=True)
        if not (dev / "partition").is_file() or not any(re.fullmatch(r"usb\d+", s) for s in dev.parts):
            continue
        if any("ufs" in s.lower() for s in dev.parts) or not re.fullmatch("sd[a-z]+[0-9]+", dev.name):
            continue
        number = (dev / "dev").read_text().strip()
        require(number not in mounts and not any((dev / "holders").iterdir()), "请使用未挂载的独立 U 盘")
        path = Path("/dev") / dev.name
        ident = path.lstat()
        require(
            stat.S_ISBLK(ident.st_mode) and ident.st_rdev == os.makedev(*map(int, number.split(":"))),
            "USB 设备信息不一致",
        )
        fs = sp.run(
            ["blkid", "-p", "-s", "TYPE", "-o", "value", path],
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            timeout=10,
            text=True,
        ).stdout.strip()
        if fs in ("vfat", "ext4", "exfat"):
            candidates.append((path, number, fs))
    return choose_volume(candidates, install=install)


@contextmanager
def mounted(write=False, expected=None, *, install=False):
    path, number, fs = external(install=install)
    require(expected is None or expected == number, "U 盘发生变化，请重新备份")
    dest = Path("/run/iceland-usb")
    dest.mkdir(mode=0o700, exist_ok=True)
    require(not dest.is_symlink() and not os.path.ismount(dest), "挂载点已占用")
    changed = False
    if write and sp.check_output(["blockdev", "--getro", path]).strip() == b"1":
        sp.run(["blockdev", "--setrw", path], check=True)
        changed = True
    try:
        flags = "nodev,nosuid,noexec," + ("rw" if write else ("ro,noload" if fs == "ext4" else "ro"))
        sp.run(["mount", "-t", fs, "-o", flags, path, dest], check=True, timeout=20)
        try:
            require(os.path.ismount(dest) and dest.stat().st_dev == path.stat().st_rdev, "USB 挂载失败")
            if write:
                statv = os.statvfs(dest)
                require(statv.f_bsize * statv.f_bavail >= 120 << 20, "U 盘可用空间小于 120 MiB")
            yield dest, number
        finally:
            sp.run(["umount", dest], check=True, timeout=30)
    finally:
        if changed:
            sp.run(["blockdev", "--setro", path], check=True)
