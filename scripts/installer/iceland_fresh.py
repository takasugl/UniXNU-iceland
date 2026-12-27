# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 first-use backend. Linux RAM only. No CLI or remote execution."""

from contextlib import contextmanager
from functools import partial
import fcntl
import os
from pathlib import Path
import stat
import struct
import time

import iceland_center as center
import iceland_firstboot as boot
import iceland_media as media
import iceland_probe as probe
import iceland_stock_gpt as gpt
import iceland_transaction as tx
from iceland_layout import BLOCK, GPT, partition, require
import iceland_usb

mounted = partial(iceland_usb.mounted, install=True)

FLAG = Path("/etc/iceland/first-install")
M = 1 << 20
LOCAL_TAG = b"ICELOCAL"


def armed():
    operator = Path("/etc/iceland/operator-enabled")
    return (
        os.geteuid() == 0
        and FLAG.is_file()
        and not FLAG.is_symlink()
        and FLAG.read_text().strip() == "OPD2513-stock-v1"
        and operator.is_file()
        and not operator.is_symlink()
        and operator.read_text().strip() == "v0.2"
        and not Path("/etc/iceland/usb-host.pub").exists()
    )


def _match_flags(first, second):
    return not (first & (1 << 50)) and (second & ((1 << 50) | (1 << 54) | (1 << 55))) == (1 << 50) | (1 << 54)


class CapacityOnly(ValueError):
    def __init__(self, plan):
        super().__init__("当前布局仅支持容量测算")
        self.plan = plan


def _survey(lun, parts):
    size = probe._capacity(lun)
    geometry = dict(disk_bytes=size, sector_size=BLOCK)
    pair = gpt.read_edges(lambda off, n: probe._block(lun, off, n), **geometry)
    try:
        table = GPT(*pair, BLOCK, size // BLOCK)
    except ValueError:
        require(size == gpt.DISK_BYTES and gpt.transition_hint(*pair),
                "主、备分区表不一致或损坏，已停止")
        # A torn table must never be treated as a new installation.
        return pair, None, True
    if "unixnu" in parts:
        user, mac = partition(table, "userdata"), partition(table, "unixnu")
        require(size == gpt.DISK_BYTES and user["start"] == gpt.USER_FIRST
                and user["end"] + 1 == mac["start"] == gpt.MACOS_FIRST and mac["end"] == gpt.MACOS_LAST,
                "已有分区与支持的双系统布局不符，已保护")
        probe._check_mapping(probe._disk(*pair), parts, ("userdata", "unixnu"))
        return pair, None, False
    try:
        table, plan = gpt.measure(*pair, **geometry)
    except ValueError as exc:
        raise ValueError("未识别为完整 Android 分区，请保留原布局") from exc
    probe._check_mapping(table, parts, ("userdata",))
    if plan["profile"] != "fixed":
        raise CapacityOnly(plan)
    return pair, plan, False


def inventory():
    identity = probe._identity()
    require(identity["slot"] == "b" and identity["boot_environment"] == "uboot-ram", "需要在 B 槽临时引导")
    parts = probe._devices(allow_stock=True, survey=True)
    lun, system = parts["userdata"].parent, parts["boot_b"].parent
    (primary, backup), plan, interrupted = _survey(lun, parts)
    identity.update(disk_bytes=probe._capacity(lun), sector_size=BLOCK, layout=plan)
    require(identity["disk_bytes"] == gpt.DISK_BYTES, "主存储容量已变化")
    pending = probe._block(lun, tx.PENDING, BLOCK)
    resume = pending[:8] == b"ICEPEND1"
    require(not interrupted or resume, "分区表不一致，缺少有效续装记录")
    if resume:
        require(gpt.transition_hint(primary, backup), "分区与原首装布局不符，已停止续装")
        end = 48 if pending[40:48] == LOCAL_TAG else 40
        require(pending == center.pack(pending[:end]), "续装记录损坏，请保留原备份")
    if "unixnu" in parts and not resume:
        return None
    if resume and pending[40:48] == LOCAL_TAG:
        identity["local_resume"] = True
    if not resume:
        require(plan and plan["profile"] == "fixed", "检测到其他系统，停止首装")
        require(gpt.validate(gpt.prepare(primary, backup, **tx.GEOMETRY)) == plan,
                "机身分区与首装方案不符")
    size = probe._capacity(system)
    boot_table = probe.read_gpt(lambda i, n: probe._block(system, i * BLOCK, n * BLOCK), BLOCK, size // BLOCK)
    probe._check_mapping(boot_table, parts, tx.BOTH)
    a, b = [partition(boot_table, k) for k in tx.BOTH]
    require(
        b["start"] == 379830
        and _match_flags(a["flags"], b["flags"])
        and all(probe._capacity(parts[k]) == probe.BOOT_BYTES for k in tx.BOTH),
        "原厂 B 槽未确认成功或容量不匹配",
    )
    markers = [x for x in Path("/proc/cmdline").read_text().split() if x.startswith("ice.abl_unlocked=")]
    identity.update(
        unlocked=markers == ["ice.abl_unlocked=1"],
        successful=True,
        boot_table=probe.digest(boot_table.primary + boot_table.backup),
    )
    for k in tx.BOTH:
        identity[k] = probe._block(parts[k], 0, probe.BOOT_BYTES)
    if resume and "unixnu" in parts and probe.digest(identity["boot_b"]) != boot.STOCK_B_SHA256:
        # A committed B may survive a reset just before the marker is cleared.
        # Only the independent signed resident verifier can admit this state.
        return None
    for k, pins in [
        ("boot_b", (boot.STOCK_B_SHA256,)),
        ("boot_a", (boot.STOCK_A_SHA256, boot.STOCK_B_SHA256)),
    ]:
        boot._stock(identity[k], probe.digest(identity[k]), pins)
    require(parts == probe._devices(allow_stock=True), "设备已更换")
    return identity, parts, (primary, backup), resume


def inspect():
    try:
        found = inventory()
    except CapacityOnly as preview:
        return dict(capacity_only=True, layout=preview.plan, slot="b", writes_enabled=False)
    if found is None:
        return None
    identity, parts, pair, resume = found
    return dict(
        fresh=True,
        slot="b",
        boot_environment="uboot-ram",
        unlocked=identity["unlocked"],
        session=identity["boot_session"],
        disk=probe.digest(b"".join(pair)),
        resume=resume,
        boot_table=identity["boot_table"],
        mirror=identity["boot_a"] != identity["boot_b"],
        layout=identity["layout"],
        **({"local_resume": True} if identity.get("local_resume") else {}),
    )


def check_original(model, public_key, *, usb_root=None):
    """Read a completed first installation only. Never select or mount removable media."""
    from types import SimpleNamespace
    import iceland_local as local

    require(model.get("fresh_origin") and model.get("mode") == "live"
            and model.get("boot_session") and model.get("boot_gpt_sha256"), "需要已验证的本机首装记录")
    parts = probe._devices()

    def identify():
        # _live rechecks UFS sector size, both GPT copies and kernel mappings.
        current, _ = probe._live()
        require(all(current.get(k) == model.get(k) for k in (
            "model", "slot", "boot_environment", "boot_session", "disk_bytes", "boot_gpt_sha256"
        )) and parts == probe._devices(), "设备或启动会话发生变化")
        return dict(current, sector_size=BLOCK, boot_table=current["boot_gpt_sha256"])

    def read_boot(name):
        require(name in tx.BOTH, "引导目标错误")
        return probe._block(parts[name], 0, probe.BOOT_BYTES)

    io = SimpleNamespace(identity=identify(), boot=read_boot,
                         read=partial(probe._block, parts["unixnu"].parent))
    report = (local.restore_preflight(io, public_key) if usb_root is None else
              tx.restore_preflight(io, public_key, usb_root=usb_root))
    require(io.identity == identify(), "核对原厂备份时设备发生变化")
    return report


def _open(node, flags):
    device = os.makedev(*map(int, (node / "dev").read_text().split(":")))
    fd = os.open(Path("/dev") / node.name, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if stat.S_ISBLK(info.st_mode) and info.st_rdev == device:
        return fd
    os.close(fd)
    raise ValueError("设备节点不匹配")


class Linux:
    ERASABLE = ((gpt.USER_OFFSET, gpt.OLD_ANDROID_BYTES), (33352 * BLOCK, 64 * M))

    def __init__(self, identity, parts):
        self.identity, self.parts = identity, parts
        self.lun = parts["userdata"].parent
        self.fd = None

    def guard(self):
        current = probe._identity()
        require(
            armed()
            and current["boot_session"] == self.identity["boot_session"]
            and current["slot"] == "b"
            and current["boot_environment"] == "uboot-ram"
            and self.identity["successful"]
            and self.identity["unlocked"]
            and self.parts == probe._devices(allow_stock=True),
            "设备状态改变或此环境不允许首装",
        )
        charge = center.battery_percent()
        require(charge is not None and charge >= 50, "电量需达到 50%，请保持供电")
        mounted_ids = {s.split()[2] for s in Path("/proc/self/mountinfo").read_text().splitlines()}
        for disk in (self.lun, self.parts["boot_b"].parent):
            for child in disk.iterdir():
                if (child / "partition").is_file():
                    require(
                        (child / "dev").read_text().strip() not in mounted_ids
                        and not any((child / "holders").iterdir()),
                        "存储设备正在使用",
                    )

    @contextmanager
    def exclusive(self):
        self.guard()
        fd = _open(self.lun, os.O_EXCL | os.O_RDWR)
        try:
            require(
                struct.unpack("Q", fcntl.ioctl(fd, 0x80081272, bytes(8)))[0] == gpt.DISK_BYTES
                and struct.unpack("I", fcntl.ioctl(fd, 0x1268, bytes(4)))[0] == BLOCK,
                "设备容量不符",
            )
            self.fd = fd
            yield
        finally:
            self.fd = None
            os.close(fd)

    def read(self, off, n):
        if self.fd is None:
            return probe._block(self.lun, off, n)
        require(0 <= off and 0 < n <= gpt.DISK_BYTES - off, "非法读取范围")
        return center._read(self.fd, off, n)

    def write(self, off, data):
        n = len(data)
        require(
            self.fd is not None
            and off % BLOCK == 0
            and n % BLOCK == 0
            and 0 < n <= media.STEP
            and (
                tx.ROOT <= off <= tx.ROOT + gpt.MACOS_BYTES - n
                or (n == BLOCK and off in (BLOCK, 2 * BLOCK, gpt.BACKUP_OFFSET, gpt.DISK_BYTES - BLOCK))
            ),
            "拒绝超出首装范围的写入",
        )
        return os.pwrite(self.fd, data, off)

    def zero(self, off, n, progress):
        # BLKZEROOUT gives defined zero reads. Never substitute an unverified discard.
        require(
            self.fd is not None
            and (off, n) in self.ERASABLE,
            "拒绝清除其他分区",
        )
        for pos in range(0, n, 1024 * M):
            if pos % (8 * 1024 * M) == 0:
                progress(f"重新分配 Android 存储    {100 * pos // n}%")
            fcntl.ioctl(self.fd, 0x127F, struct.pack("QQ", off + pos, min(n - pos, 1024 * M)))

    def sync(self):
        os.fsync(self.fd)
        # Drop Linux block cache before readback on the exclusive UFS LUN.
        fcntl.ioctl(self.fd, 0x1261)

    def refresh(self, tables):
        fcntl.ioctl(self.fd, 0x125F)
        table = GPT(tables["gpt-primary.after"], tables["gpt-backup.after"], BLOCK, gpt.DISK_BLOCKS)
        for _ in range(40):
            try:
                now = probe._devices()
                require(
                    now["userdata"].parent == self.lun and all(now[k] == self.parts[k] for k in tx.BOTH),
                    "UFS 设备改变",
                )
                probe._check_mapping(table, now, ("userdata", "unixnu"))
                for node in self.lun.iterdir():
                    if not (node / "partition").is_file():
                        continue
                    ctl = _open(node, os.O_RDONLY)
                    try:
                        fcntl.ioctl(ctl, 0x125D, struct.pack("i", 1))
                        require(
                            struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 1, "分区写保护未恢复"
                        )
                    finally:
                        os.close(ctl)
            except (OSError, ValueError):
                time.sleep(0.1)
                continue
            self.parts = now
            return
        raise ValueError("新分区没有就绪，请保留安装盘并重新从内存启动")

    def boot(self, key):
        require(key in tx.BOTH, "未知启动目标")
        return probe._block(self.parts[key], 0, probe.BOOT_BYTES)

    def replace(self, key, data):
        require(self.fd is not None and key in tx.BOTH and len(data) == probe.BOOT_BYTES, "引导范围无效")
        node = self.parts[key]
        ctl = _open(node, os.O_RDONLY)
        try:
            require(struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 1, "启动分区保护状态异常")
            fcntl.ioctl(ctl, 0x125D, struct.pack("i", 0))
            try:
                require(struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 0, "引导分区仍受写保护")
                fd = _open(node, os.O_RDWR | os.O_EXCL)
                try:
                    for pos in range(0, len(data), M):
                        require(os.pwrite(fd, data[pos : pos + M], pos) == M, "引导写入不完整")
                    os.fsync(fd)
                    fcntl.ioctl(fd, 0x1261)
                finally:
                    os.close(fd)
            finally:
                fcntl.ioctl(ctl, 0x125D, struct.pack("i", 1))
                require(struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 1, "引导写保护未恢复")
        finally:
            os.close(ctl)


def process(model, key, progress, *, online=False, confirm=None):
    """Re-discover at each transition. No persistent writes during preview."""
    require(model.get("fresh") and inspect() == model, "设备状态已变化，请重新检查")
    require(not model.get("local_resume"), "上次使用机身备份，请选择联网续装")
    original, parts, pair, resume = inventory()
    io = Linux(original, parts)
    require(
        probe.digest(b"".join(pair)) == model["disk"]
        and original["boot_table"] == model["boot_table"]
        and original["boot_session"] == model["session"],
        "设备身份已变化",
    )
    with mounted() as (root, dev):
        prior = (root / tx.BACKUP).exists()
        require(not resume or prior, "续装需要原安装盘与原备份")
        if prior:
            saved = tx.load_backup(root, original)
            tx.check_state(io, saved)
        package = media.verify(
            root / "Iceland-Install",
            key,
            saved.android if prior else original,
            progress,
            online=online,
            expected=confirm["identity"] if confirm else None,
        )
        if prior:
            require(saved.package == package.identity, "请使用与备份匹配的安装包")
    review = dict(
        identity=package.identity, usb=dev, online=online, mirror=package.target.report["write_boot_a"],
        code=package.code, layout=gpt.validate(saved.tables) if prior else original["layout"],
        disk=model["disk"], boot_table=model["boot_table"], session=model["session"],
    )
    if confirm is None:
        return review
    require(
        confirm == review and (resume or model["mirror"] == review["mirror"]) and armed(),
        "安装确认信息已失效",
    )
    io.guard()
    if not prior:
        require(not resume, "缺少原始备份")
        saved = tx.Saved(
            gpt.prepare(*pair, **tx.GEOMETRY), original, original["boot_table"], package.identity
        )
        progress("正在备份原厂引导和分区表到安装盘…")
        with mounted(write=True, expected=dev) as (root, _):
            info = os.statvfs(root)
            require(info.f_bsize * info.f_bavail >= 200 * M, "安装盘需要至少 200 MiB 可用空间")
            saved.write(root)
    with mounted(expected=dev) as (root, _):
        token = saved.token()
        verified = tx.load_backup(root, original, token)
        require(
            package.directory == root / "Iceland-Install" and not package.directory.is_symlink(),
            "安装盘已更换",
        )
        progress("正在最终复核安装盘，尚未清空设备…")
        for _ in package.chunks():
            pass
        with io.exclusive():
            tx.install(
                io,
                verified,
                package,
                progress,
                backup_token=token,
                erase_android=True,
                change_boot_a=confirm["mirror"],
            )
    return review
