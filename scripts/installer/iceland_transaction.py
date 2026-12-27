# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Fixed OPD2513 first install. All offsets are absolute bytes. No device discovery here."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import struct

import iceland_stock_gpt as gpt
import iceland_center as center
import iceland_firstboot as boot
import iceland_clean as clean
import iceland_media as media
import iceland_origin as origin
import iceland_probe as probe
import iceland_update as up
from iceland_layout import BLOCK, MACOS_BYTES, require, partition

GEOMETRY = dict(disk_bytes=gpt.DISK_BYTES, sector_size=BLOCK)
ROOT = gpt.MACOS_OFFSET
DATA = ROOT + media.ROOT_SIZE
PAYLOAD = DATA + clean.META_BYTES
TAIL = ROOT + center.START
PENDING = TAIL + (496 << 20)
# No writes outside old Android userdata, metadata and the four GPT pages on LUN0.
require(
    PAYLOAD + clean.layout.DATA_BYTES <= TAIL and PENDING + BLOCK <= ROOT + MACOS_BYTES,
    "invalid first install offsets",
)
BACKUP = "Iceland-Original"
BOTH = ("boot_a", "boot_b")


@dataclass(frozen=True)
class Saved:
    tables: dict
    android: dict
    boot_table: str
    package: str

    def manifest(self):
        gpt.validate(self.tables)
        return up._canonical(
            dict(
                schema="ICEFRESH1",
                boot_table=self.boot_table,
                package=self.package,
                tables={name: probe.digest(data) for name, data in self.tables.items()},
                android={name: probe.digest(self.android[name]) for name in BOTH},
            )
        )

    def token(self):
        return probe.digest(self.manifest())

    def marker(self):
        return center.pack(b"ICEPEND1" + bytes.fromhex(self.token()))

    def write(self, root):
        folder = Path(root) / BACKUP
        folder.mkdir(mode=0o700)
        for key, data in self.tables.items():
            up._write(folder, key, data)
        for key in BOTH:
            up._write(folder, key, self.android[key])
        up._write(folder, "plan.json", self.manifest())
        up._sync_dir(folder)
        up._sync_dir(folder.parent)


def load_backup(root, identity, expected=None):
    folder = Path(root) / BACKUP
    require(folder.is_dir() and not folder.is_symlink(), "缺少初次安装时的原始备份")
    raw = probe.regular(folder / "plan.json", 4096, exact=False)
    doc = json.loads(raw, object_pairs_hook=up._unique)
    require(type(doc) is dict and type(doc.get("package")) is str, "备份索引错误")
    boot._pin(doc["package"])
    tables = {name: probe.regular(folder / name, size) for name, size in gpt.FILES.items()}
    android = dict(identity)
    for name in BOTH:
        android[name] = probe.regular(folder / name, probe.BOOT_BYTES)
    saved = Saved(tables, android, identity["boot_table"], doc["package"])
    require(saved.manifest() == raw and (expected is None or saved.token() == expected), "原始备份回读不一致")
    require(
        probe.digest(android["boot_a"]) in (boot.STOCK_A_SHA256, boot.STOCK_B_SHA256)
        and probe.digest(android["boot_b"]) == boot.STOCK_B_SHA256,
        "原始引导备份不匹配",
    )
    return saved


class ExternalBackupRequired(ValueError):
    """No matching onboard provenance. Only the external path can check further."""


def restore_preflight(io, public_key, *, usb_root):
    """Check Iceland-Original against the completed first installation, without writing.

    The caller supplies an offline read-only adapter with read(offset, length),
    boot(name) and a current identity from the device, including the verified
    boot-LUN GPT digest and measured disk_bytes and sector_size. Never take
    that identity from the archive. No result from this check authorizes
    rollback, resizing, or an Android data restore.
    """
    return _restore_preflight(io, public_key, usb_root=usb_root)


def _original_record(io, boot_table, before):
    # Filter mismatched devices and installation methods before probing the
    # archive. This checksum alone does not authenticate a backup.
    page = io.read(TAIL + center.RECORD, BLOCK)
    raw = page[:-32].rstrip(b"\0")
    require(raw and center.pack(raw) == page, "本机首装记录损坏")
    plan = json.loads(raw, object_pairs_hook=up._unique)
    require(
        type(plan) is dict and plan.get("schema") == "ICEFRESH1" and plan.get("boot_table") == boot_table
        and type(plan.get("tables")) is dict
        and plan["tables"].get("gpt-primary.after") == probe.digest(before[0])
        and plan["tables"].get("gpt-backup.after") == probe.digest(before[1]),
        "首装记录与本机分区表不符",
    )
    boot._pin(plan.get("package"))
    return page, plan["package"]


def _restore_preflight(io, public_key, *, usb_root=None, onboard_reader=None):
    # A completed installation has a signed dual-boot B and no pending marker.
    # Keep this separate from check_state(), which only admits forward resume.
    onboard = onboard_reader is not None
    require(onboard != (usb_root is not None), "请选择一种原厂备份来源")
    identity = dict(io.identity)
    require(
        identity.get("model") == "OPD2513" and identity.get("slot") == "b"
        and identity.get("boot_environment") == "uboot-ram",
        "需要在本机 B 槽内存环境核对原厂备份",
    )
    boot._pin(identity.get("boot_table"))
    geometry = {name: identity.get(name) for name in GEOMETRY}
    before = gpt.read_pair(io.read, **geometry)
    disk = probe._disk(*before)
    part = partition(disk, "unixnu")
    require(part["start"] == gpt.MACOS_FIRST and part["end"] == gpt.MACOS_LAST, "分区范围不符")
    root = probe._legacy_root(io.read(ROOT, BLOCK))
    require(io.read(PENDING, BLOCK) == center.ZERO, "安装尚未完成，不能核对恢复方案")
    require(center.valid_personal(io.read(TAIL + center.PERSONAL, BLOCK)), "缺少本机安装标识")

    # Authenticate the resident origin before looking inside the backup area.
    page = io.read(TAIL + center.PROOF, BLOCK)
    require(len(page) == BLOCK, "首装凭据读取不完整")
    n = struct.unpack_from("<I", page)[0]
    require(0 < n <= up.MAX_MANIFEST and center.pack(page[:68 + n]) == page, "首装凭据损坏")
    raw, sig = page[68:68 + n], page[4:68]
    size, _ = origin.proof(raw, sig, public_key)["files"]["resident.img"]
    require(size % BLOCK == 0 and size <= 192 << 20, "维护环境长度不符")
    stock = io.read(TAIL + center.FACTORY, probe.BOOT_BYTES)
    current = io.boot("boot_b")
    doc = origin.verify(raw, sig, public_key, current, stock, io.read(TAIL + center.KIT, size))
    require(io.read(TAIL, BLOCK) == center.anchor(doc) and io.boot("boot_a") == stock, "原厂引导来源不符")
    metadata = io.read(DATA, clean.META_BYTES)
    probe._reject_unified(metadata, metadata=True)
    probe.layout.preview(disk, root, seed=doc["seed"], metadata=metadata, expected_seed=doc["seed_id"])

    record, package = _original_record(io, identity["boot_table"], before)
    if onboard:
        if package != probe.digest(raw):
            raise ExternalBackupRequired("无法确认机身备份，请核对原安装 U 盘")
        saved = onboard_reader(io, identity)
    else:
        # The USB ID includes the initial personal profile. Never reconstruct it
        # from today's mutable Data. The original canonical plan is still on disk.
        saved = load_backup(usb_root, identity)
    require(
        saved.boot_table == identity["boot_table"] and saved.android["boot_b"] == stock
        and record == center.pack(saved.manifest()),
        "原厂备份与本机安装记录不符",
    )
    require(
        before == (saved.tables["gpt-primary.after"], saved.tables["gpt-backup.after"])
        and gpt.state(saved.tables, io.read, **geometry) == "converted"
        and io.read(TAIL + center.PROOF, BLOCK) == page and io.read(TAIL + center.RECORD, BLOCK) == record
        and io.read(PENDING, BLOCK) == center.ZERO and io.identity == identity
        and io.boot("boot_a") == stock and io.boot("boot_b") == current,
        "原厂备份与当前设备或分区表不匹配",
    )
    return dict(verified=True, backup_source="onboard" if onboard else "usb",
                writes_enabled=False, data_backed_up=False, android_restore_supported=False)


def _put(io, offset, data):
    require(offset % BLOCK == 0 and len(data) > 0 and len(data) % BLOCK == 0, "unaligned region")
    for index in range(0, len(data), media.STEP):
        chunk = memoryview(data)[index : index + media.STEP]
        require(io.write(offset + index, chunk) == len(chunk), "机身写入中断")
    io.sync()
    for index in range(0, len(data), media.STEP):
        chunk = memoryview(data)[index : index + media.STEP]
        require(io.read(offset + index, len(chunk)) == chunk, "机身回读失败")


def _system(io, package, progress):
    # Publish SHNGROOT only after the OS windows and initial Data are durable.
    _put(io, ROOT, center.ZERO)
    _put(io, DATA, center.ZERO)
    pos = 0
    digest = hashlib.sha256()
    for offset, chunk in package.chunks():
        require(offset == pos and chunk and pos + len(chunk) <= media.ROOT_SIZE, "系统内容不连续")
        digest.update(chunk)
        if not offset:
            require(chunk[:BLOCK] == clean.root_header(), "系统头不匹配")
            chunk = chunk[BLOCK:]
            offset += BLOCK
        if chunk:
            _put(io, offset + ROOT, chunk)
        if pos % (256 << 20) == 0:
            progress(f"写入并回读 macOS   {pos * 100 // media.ROOT_SIZE}%")
        pos = offset + len(chunk)
    require(pos == media.ROOT_SIZE and digest.hexdigest() == media.ROOT_SHA, "系统来源变更")
    progress("正在初始化并核验 283 GiB 数据卷…")
    # Batch adjacent changes, including zero pages overriding the immutable seed.
    run, base = bytearray(), None
    for index, page in clean.overlay_pages(package.metadata, package.present):
        at = PAYLOAD + index * BLOCK
        require(PAYLOAD <= at <= TAIL - BLOCK, "用户数据越界")
        if run and (len(run) >= media.STEP or base + len(run) != at):
            _put(io, base, run)
            run.clear()
        if not run:
            base = at
        run.extend(page)
    require(run, "没有初始用户数据")
    _put(io, base, run)
    _put(io, DATA + BLOCK, package.metadata[BLOCK:])
    _put(io, DATA, package.metadata[:BLOCK])
    _put(io, ROOT, clean.root_header())


def _resident(io, saved, package):
    info = package.target.report
    kit, proof = package.kit, package.proof
    require(
        len(kit) == info["kit_size"]
        and probe.digest(kit) == info["kit_sha256"]
        and len(kit) <= 192 << 20
        and info["origin_sha256"] == boot.STOCK_B_SHA256,
        "驻留组件不匹配",
    )
    # This is a new factory origin, never a legacy plus32 backup.
    anchor = center.pack(
        center.ANCHOR.pack(
            b"ICEMNT02", 2, len(kit), bytes.fromhex(info["kit_sha256"]), bytes.fromhex(boot.STOCK_B_SHA256)
        )
    )
    # These bytes remain on this installation. Retain a committed page when
    # resuming after an interruption. Never import them from the release.
    personal = io.read(TAIL + center.PERSONAL, BLOCK)
    if personal == center.ZERO:
        personal = center.pack(b"ICEADT01" + os.urandom(264))
    require(center.valid_personal(personal), "本机安装标识校验失败")
    records = (
        (center.PERSONAL, personal),
        (center.PROOF, center.pack(struct.pack("<I", len(proof)) + package.signature + proof)),
        (center.FACTORY, saved.android["boot_b"]),
        (center.RECORD, center.pack(saved.manifest())),
        (center.KIT, kit),
        (BLOCK, center.selector(1, 0, center.DEFAULT, center.DEFAULT)),
        (0, anchor),
    )
    for at, data in records:
        require(TAIL + at + len(data) <= PENDING, "维护组件越界")
        _put(io, TAIL + at, data)


def _boot(io, saved, package):
    plan = package.target
    require(
        io.boot("boot_b") == saved.android["boot_b"]
        and io.boot("boot_a") in (saved.android["boot_a"], plan.boot_a),
        "引导分区发生变动",
    )
    touched = []
    try:
        for name in BOTH:
            data = getattr(plan, name)
            if data != io.boot(name):
                touched.append(name)
                io.replace(name, data)
                require(io.boot(name) == data, "启动项回读不一致")
        boot.verify_readback(plan, io.boot("boot_a"), io.boot("boot_b"))
    except Exception as error:
        # Restore B first. Never try to restore GPT or the old filesystem.
        for name in reversed(touched):
            io.replace(name, saved.android[name])
            require(io.boot(name) == saved.android[name], "引导恢复失败，请保留备份并停止操作")
        if io.boot("boot_a") != saved.android["boot_a"]:
            require(io.boot("boot_a") == plan.boot_a and io.boot("boot_b") == saved.android["boot_b"],
                    "引导恢复状态异常，请保留备份并停止操作")
            raise ValueError("启动写入失败，已核对原 B 槽，保留已完成的 A 槽副本。请使用原备份续装。") from error
        raise ValueError("启动写入失败，已回读原引导。Android 数据已清除，请使用原备份续装。") from error


def check_state(io, saved):
    status = gpt.state(saved.tables, io.read, **GEOMETRY)
    pending = io.read(PENDING, BLOCK)
    # A power cut may leave a durable marker but both GPT copies still stock.
    if status != "stock" or pending.startswith(b"ICEPEND1"):
        require(pending == saved.marker(), "不是本次中断的安装，禁止覆盖")
    allowed_a = (
        (saved.android["boot_a"], saved.android["boot_b"])
        if status == "converted"
        else (saved.android["boot_a"],)
    )
    require(
        io.boot("boot_a") in allowed_a and io.boot("boot_b") == saved.android["boot_b"],
        "原厂启动内容不匹配，停止续装",
    )
    return status


def install(io, saved, package, progress, *, backup_token, erase_android, change_boot_a):
    require(
        erase_android is True and backup_token == saved.token() and saved.package == package.identity,
        "必须验证本机备份、安装来源并明确确认清除 Android 数据",
    )
    require(package.target.report["write_boot_a"] is change_boot_a, "需要单独确认 Android 引导备份位置")
    status = check_state(io, saved)
    io.guard()
    if status != "stock":
        require(
            io.read(DATA, BLOCK) in (center.ZERO, package.metadata[:BLOCK])
            and io.read(ROOT, BLOCK) in (center.ZERO, clean.root_header()),
            "中断后系统或用户数据已变化，不能续装",
        )
    if status == "stock":
        progress("正在清除已确认的 Android 用户数据…")
        old = gpt.GPT(
            saved.tables["gpt-primary.before"], saved.tables["gpt-backup.before"], BLOCK, gpt.DISK_BLOCKS
        )
        meta = partition(old, "metadata")
        io.zero(gpt.USER_OFFSET, gpt.OLD_ANDROID_BYTES, progress)
        io.zero(meta["start"] * BLOCK, (meta["end"] - meta["start"] + 1) * BLOCK, progress)
        io.sync()
        for at in (gpt.USER_OFFSET, meta["start"] * BLOCK, ROOT, DATA, TAIL, PENDING):
            require(io.read(at, BLOCK) == center.ZERO, "清除后回读失败")
        _put(io, PENDING, saved.marker())
    progress("正在核对主、备分区表…")
    io.guard()
    gpt.apply(saved.tables, io.read, io.write, io.sync, **GEOMETRY, backup_verified=True, erase_userdata=True)
    io.refresh(saved.tables)
    require(check_state(io, saved) == "converted", "分区布局未生效")
    _system(io, package, progress)
    progress("正在安装机身维护入口…")
    _resident(io, saved, package)
    io.guard()
    progress("正在安装双系统引导，切勿断电…")
    _boot(io, saved, package)
    # Stale markers cannot authorize a reinstall: both stock boot digests are mandatory.
    _put(io, PENDING, center.ZERO)
    progress("系统和引导均已回读")
