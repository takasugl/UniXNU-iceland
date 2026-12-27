# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 network first install. Both the archive and the cache live on LUN0.

Only install() creates a new transaction, after explicit wipe consent. The
caller authenticates the release before asking for consent and again when
acquiring it. No cache file or on-device checksum authenticates a release.
"""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
import struct
import subprocess as sp
import tempfile
import uuid

import iceland_center as center
import iceland_firstboot as boot
import iceland_fresh as fresh
import iceland_probe as probe
import iceland_stock_gpt as gpt
import iceland_transaction as tx
from iceland_layout import BLOCK, DATA_BYTES, require

M = 1 << 20
# The unused 230 MiB between the end of the Data overlay and maintenance.
# Never probe this space for "free" pages or claim it in an existing layout.
ARCHIVE = tx.TAIL - 200 * M
END = ARCHIVE + BLOCK + sum(gpt.FILES.values()) + 2 * probe.BOOT_BYTES
CACHE_BYTES = 64 << 30
CACHE = tx.ROOT - CACHE_BYTES
META = (33352 * BLOCK, 64 * M)
ERASE = (
    (gpt.USER_OFFSET, ARCHIVE - gpt.USER_OFFSET),
    (END, tx.PENDING - END),
    (tx.PENDING + BLOCK, gpt.BACKUP_OFFSET - tx.PENDING - BLOCK),
)
require(
    gpt.USER_OFFSET < CACHE < tx.ROOT
    and tx.PAYLOAD + DATA_BYTES <= ARCHIVE < END <= tx.TAIL < tx.PENDING
    and all(n > 0 and off % BLOCK == n % BLOCK == 0 for off, n in ERASE),
    "invalid local backup or staging geometry",
)


class Linux(fresh.Linux):
    # There is deliberately no whole-userdata erase in this backend.
    ERASABLE = ERASE + (META, (CACHE, CACHE_BYTES))


class Saved(tx.Saved):
    def marker(self):
        return center.pack(b"ICEPEND1" + bytes.fromhex(self.token()) + fresh.LOCAL_TAG)

    def header(self):
        return center.pack(fresh.LOCAL_TAG + boot._pin(self.package) + self.manifest())

    @property
    def mirror(self):
        return self.android["boot_a"] != self.android["boot_b"]


def _check_android(identity):
    boot._pin(identity["boot_table"])
    for name, pins in (("boot_a", (boot.STOCK_A_SHA256, boot.STOCK_B_SHA256)),
                       ("boot_b", (boot.STOCK_B_SHA256,))):
        image = identity[name]
        boot._stock(image, probe.digest(image), pins)


def read_backup(io, identity):
    """Recreate the manifest from fixed-size records and this device's boot GPT."""
    page = io.read(ARCHIVE, BLOCK)
    require(page[:8] == fresh.LOCAL_TAG and center.pack(page[:-32]) == page, "机身引导备份索引损坏")
    source = page[8:40].hex()
    pos = ARCHIVE + BLOCK
    tables = {}
    for name, length in gpt.FILES.items():
        tables[name] = io.read(pos, length)
        pos += length
    original = dict(identity)
    for name in tx.BOTH:
        original[name] = io.read(pos, probe.BOOT_BYTES)
        pos += probe.BOOT_BYTES
    _check_android(original)
    saved = Saved(tables, original, identity["boot_table"], source)
    require(saved.header() == page, "机身备份与原厂引导、分区表或安装来源不符")
    return saved


def restore_preflight(io, public_key):
    """Read-only original A/B and GPT check for a completed online installation."""
    return tx._restore_preflight(io, public_key, onboard_reader=read_backup)


def _save(io, saved):
    # A power cut before publishing PENDING leaves the original GPT and boot
    # images intact. A new attempt still needs the full stock checks and consent.
    page = saved.header()
    _check_android(saved.android)
    require(tx.check_state(io, saved) == "stock", "仅原厂布局可以建立机身备份")
    io.guard()
    pos = ARCHIVE + BLOCK
    for data in [*(saved.tables[k] for k in gpt.FILES), *(saved.android[k] for k in tx.BOTH)]:
        tx._put(io, pos, data)
        pos += len(data)
    tx._put(io, ARCHIVE, page)
    checked = read_backup(io, io.identity)
    require(checked.token() == saved.token(), "原厂备份回读不一致")
    tx._put(io, tx.PENDING, saved.marker())


def _resume(io, saved):
    require(io.read(tx.PENDING, BLOCK) == saved.marker(), "机身续装记录已变化，请停止安装")
    status = tx.check_state(io, saved)
    if status != "stock":
        # Do not reclaim this region if Android reformatted its volumes.
        require(
            io.read(gpt.USER_OFFSET, BLOCK) == io.read(META[0], BLOCK) == center.ZERO
            and io.read(tx.ROOT, BLOCK) in (center.ZERO, tx.clean.root_header()),
            "系统或 Android 用户区已经变化，无法续装",
        )
    return status


def _open(model):
    require(model.get("fresh") and fresh.inspect() == model, "请重新检查设备")
    found = fresh.inventory()
    require(found is not None, "已有系统，停止首装")
    identity, parts, pair, resume = found
    require(
        identity["slot"] == "b" and identity["boot_environment"] == "uboot-ram"
        and identity["successful"] is True and identity["unlocked"] is True
        and identity["boot_session"] == model["session"] and identity["boot_table"] == model["boot_table"]
        and probe.digest(b"".join(pair)) == model["disk"]
        and resume is model["resume"] and resume is bool(model.get("local_resume"))
        and resume is bool(identity.get("local_resume")),
        "设备状态改变，或上次使用了外部安装盘",
    )
    return Linux(identity, parts), pair


def inspect(model):
    """Read-only local resume details. Only an exact pending transaction qualifies."""
    if not model.get("local_resume"):
        return None
    io, _ = _open(model)
    saved = read_backup(io, io.identity)
    _resume(io, saved)
    return dict(source_id=saved.package, mirror=saved.mirror)


def _prepare(io, saved, progress):
    if _resume(io, saved) == "stock":
        io.guard()
        progress("正在清除已确认的 Android 用户数据，保留原厂备份…")
        for off, n in (*ERASE, META):
            io.zero(off, n, progress)
        io.sync()
        for at in (gpt.USER_OFFSET, META[0], CACHE, tx.ROOT, tx.DATA, END, tx.TAIL, gpt.BACKUP_OFFSET - BLOCK):
            require(io.read(at, BLOCK) == center.ZERO, "清除后回读失败")
    # Re-read the entire archive after erasure and before the first GPT write.
    require(read_backup(io, io.identity).token() == saved.token(), "原厂备份未能保留")
    _resume(io, saved)
    io.guard()
    progress("正在核对分区表和机身备份…")
    gpt.apply(saved.tables, io.read, io.write, io.sync, **tx.GEOMETRY, backup_verified=True, erase_userdata=True)
    io.refresh(saved.tables)
    require(_resume(io, saved) == "converted", "分区布局未生效")


def install(model, source_id, progress, acquire, *, erase_android, change_boot_a):
    """acquire(io, saved, progress) yields a verified Media and unmounts on exit."""
    boot._pin(source_id)
    require(erase_android is True and fresh.armed() and callable(acquire), "需要明确同意清除 Android 用户数据")
    preflight()
    io, pair = _open(model)
    with io.exclusive():
        if model["resume"]:
            saved = read_backup(io, io.identity)
        else:
            saved = Saved(gpt.prepare(*pair, **tx.GEOMETRY), io.identity, io.identity["boot_table"], source_id)
        require(saved.package == source_id and saved.mirror is change_boot_a, "安装来源或引导备份方案已经变化")
        if not model["resume"]:
            progress("正在备份并回读原厂引导与分区表…")
            _save(io, saved)
        _prepare(io, saved, progress)
        written = False
        with acquire(io, saved, progress) as package:
            require(package.identity == source_id == probe.digest(package.proof), "请使用上次核验的安装版本")
            require(package.target.report["write_boot_a"] is change_boot_a, "引导写入计划不一致")
            io.guard()
            # The first block binds only the signed base seed. A renewed account
            # can change the subsequent bitmap and pages, never this header.
            require(
                _resume(io, saved) == "converted"
                and io.read(tx.DATA, BLOCK) in (center.ZERO, package.metadata[:BLOCK]),
                "机身数据卷已变化，停止安装",
            )
            tx._system(io, package, progress)
            progress("正在安装机身维护入口…")
            tx._resident(io, saved, package)
            written = True
        require(written and not getattr(io, "cache_active", False), "临时安装区仍在使用")
        io.guard()
        progress("正在清除临时安装文件，请勿断电…")
        io.zero(CACHE, CACHE_BYTES, progress)
        io.sync()
        require(
            io.read(CACHE, BLOCK) == io.read(tx.ROOT - BLOCK, BLOCK) == center.ZERO
            and io.read(tx.ROOT, BLOCK) == tx.clean.root_header()
            and io.read(tx.DATA, BLOCK) == package.metadata[:BLOCK]
            and read_backup(io, io.identity).token() == saved.token()
            and _resume(io, saved) == "converted",
            "临时区清除或原厂备份回读失败",
        )
        io.guard()
        progress("正在安装双系统引导，请勿断电…")
        tx._boot(io, saved, package)
        tx._put(io, tx.PENDING, center.ZERO)
        progress("系统、原厂备份和引导均已回读")


# Linux uapi/loop.h. Configure the already validated, exclusive LUN0 fd in
# one ioctl. A second open by path would discard its identity guarantee.
LOOP_CONFIGURE = 0x4C0A
LOOP_GET_STATUS64 = 0x4C05
AUTOCLEAR = 4
INFO = struct.Struct("<5Q4I176x")
SYS = Path("/sys/class/block")
DEV = Path("/dev")
MKFS = "/usr/sbin/mke2fs"
FSCK = "/usr/sbin/e2fsck"
MOUNT = "/bin/mount"
UMOUNT = "/bin/umount"


def free_loops():
    """Distinct unbound block devices, without opening or allocating any."""
    seen = set()
    for node in sorted(SYS.glob("loop[0-9]*"), key=lambda item: item.name):
        path = DEV / node.name
        if (node.name[4:].isdigit() and not (node / "loop").exists()
                and (node / "size").read_text().strip() == "0" and path.exists()):
            dev = os.makedev(*map(int, (node / "dev").read_text().split(":")))
            info = path.lstat()
            if dev not in seen and stat.S_ISBLK(info.st_mode) and info.st_rdev == dev and os.major(dev) == 7:
                seen.add(dev)
                yield path, dev


def _unused():
    result = next(free_loops(), None)
    require(result is not None, "缺少可用的 Linux loop 设备，请用完整首装镜像启动")
    return result


def preflight():
    """No creation, ioctl, mount or storage writes during preview."""
    require(
        "gpt" in Path("/proc/cmdline").read_text().split()
        and "ext4" in Path("/proc/filesystems").read_text().split()
        and Path("/run").is_mount(),
        "需要支持 ext4 和备用分区表的首装环境",
    )
    _unused()
    check_tools()
    return True


def check_tools():
    """Also available to the unprivileged, device-free rootfs smoke test."""
    require(
        all(os.access(name, os.X_OK) for name in (MKFS, FSCK, MOUNT, UMOUNT))
        and Path("/etc/mke2fs.conf").is_file(),
        "缺少首装临时区工具",
    )
    for tool in (MKFS, FSCK):
        result = sp.run([tool, "-V"], stdin=sp.DEVNULL, capture_output=True, timeout=10)
        require(result.returncode == 0 and Path(tool).name.encode() in result.stdout + result.stderr,
                "临时区工具无法运行")


def _bind(fd, backing, number):
    source = os.fstat(backing)
    require(stat.S_ISBLK(source.st_mode), "下层设备类型不符")
    info = INFO.pack(0, 0, 0, CACHE, CACHE_BYTES, 0, 0, 0, AUTOCLEAR)
    config = struct.pack("<II", backing, BLOCK) + info + bytes(64)
    fcntl.ioctl(fd, LOOP_CONFIGURE, config)
    actual = INFO.unpack(fcntl.ioctl(fd, LOOP_GET_STATUS64, bytes(INFO.size)))
    require(
        actual == (source.st_dev, source.st_ino, source.st_rdev, CACHE, CACHE_BYTES, number, 0, 0, AUTOCLEAR)
        and struct.unpack("Q", fcntl.ioctl(fd, 0x80081272, bytes(8)))[0] == CACHE_BYTES
        and struct.unpack("I", fcntl.ioctl(fd, 0x1268, bytes(4)))[0] == BLOCK,
        "临时区绑定或设备容量不符",
    )


@contextmanager
def _loop(io):
    path, dev = _unused()
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISBLK(info.st_mode) and info.st_rdev == dev, "临时设备节点发生变化")
        _bind(fd, io.fd, int(path.name[4:]))
        yield fd, path, dev
    finally:
        os.close(fd)  # AUTOCLEAR detaches the backing fd on the final close.
    require(not (SYS / path.name / "loop").exists(), "临时设备尚未释放")


def _matches(fd, volume):
    # Never replay an external journal. Use only a bounded, internally journaled
    # ext4 filesystem belonging to the same backup and release.
    sb = os.pread(fd, 1024, 1024)
    require(len(sb) == 1024, "临时区读取不完整")
    return (
        sb[56:58] == b"\x53\xef"
        and sb[104:120] == volume.bytes
        and struct.unpack_from("<I", sb, 24)[0] == 2
        and struct.unpack_from("<I", sb, 4)[0] == CACHE_BYTES // BLOCK
        and not any(sb[336:340])
        and not any(sb[208:224])
        and struct.unpack_from("<II", sb, 224) == (8, 0)
    )


def _filesystem(fd, path, saved):
    volume = uuid.UUID(bytes=bytes.fromhex(saved.token())[:16], version=4)
    if _matches(fd, volume):
        rc = sp.run([FSCK, "-p", path], stdin=sp.DEVNULL, capture_output=True, timeout=600).returncode
        if rc in (0, 1):
            require(_matches(fd, volume), "修复后临时区标识不符")
            return
        # Uncorrectable cache contents may be replaced. Operational errors,
        # I/O interruptions or a required reboot are not permission to format.
        require(rc == 4, "临时文件系统检查失败，请重启后续装")
    sp.run(
        [MKFS, "-q", "-F", "-t", "ext4", "-b", str(BLOCK), "-m", "0", "-i", "262144",
         "-U", str(volume), "-E", "nodiscard", path],
        stdin=sp.DEVNULL, capture_output=True, timeout=600, check=True,
    )
    os.fsync(fd)
    require(_matches(fd, volume), "临时文件系统回读失败")


@contextmanager
def workspace(io, saved):
    """Yield a private download directory. The caller verifies every reused file."""
    require(io.fd is not None and isinstance(saved, Saved) and not getattr(io, "cache_active", False),
            "需要独占的已验证机身安装区")
    io.guard()
    require(
        read_backup(io, io.identity).token() == saved.token() and _resume(io, saved) == "converted",
        "机身备份与临时区不匹配",
    )
    io.cache_active = True
    with _loop(io) as (fd, path, dev):
        _filesystem(fd, path, saved)
        root = Path(tempfile.mkdtemp(prefix="iceland-stage-", dir="/run"))
        sp.run([MOUNT, "-t", "ext4", "-o", "rw,nodev,nosuid,noexec,noatime", path, root],
               check=True, timeout=60, capture_output=True)
        try:
            require(root.is_mount() and root.stat().st_dev == dev, "挂载到错误的临时区")
            root.chmod(0o700)
            require(root.stat().st_uid == 0 and stat.S_IMODE(root.stat().st_mode) == 0o700,
                    "临时安装目录权限不符")
            yield root
        finally:
            sp.run([UMOUNT, root], check=True, timeout=120, capture_output=True)
            require(not root.is_mount(), "临时区未能卸载")
            root.rmdir()
    io.sync()
    io.cache_active = False
