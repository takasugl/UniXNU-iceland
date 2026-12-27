# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stock install inputs. The OS stays local. Only board code can come from the fork."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

import iceland_clean as clean
import iceland_firstboot as boot
import iceland_layout as layout
import iceland_probe as probe
import iceland_update as update
from iceland_layout import BLOCK, require

ROOT_SIZE = layout.ROOT_BLOCKS * BLOCK
ROOT_SHA = "221d18c76ccd6bcc0ec9141508ef109a254783d029b04e3401993450440ccc7a"
STEP = 8 << 20
BOARD = {"template.bin": 94 << 20, "resident.img": 192 << 20}
PERSONAL = {"metadata.bin": clean.META_BYTES, "present.bin": clean.MAX_PRESENT}
TARGET = dict(
    schema="ICESTOCK1",
    device="OPD2513",
    build="26C5035r",
    profile=update.PROFILE,
    repo=update.REPO,
    root=ROOT_SHA,
)


@dataclass(frozen=True)
class Media:
    directory: Path
    proof: bytes
    signature: bytes
    kit: bytes
    metadata: bytes
    present: bytes
    target: boot.FirstBoot
    identity: str
    code: str

    def chunks(self):
        return root_blocks(self.directory)


def personal_digest(profile):
    """Local transport checksum only. The board signature never covers a user's private data."""
    return (probe.digest(update._canonical(profile)) + "\n").encode("ascii")


def root_blocks(folder):
    digest = hashlib.sha256()
    with update._regular(folder / "ROOT.img", ROOT_SIZE, ROOT_SIZE) as stream:
        for pos in range(0, ROOT_SIZE, STEP):
            n = min(STEP, ROOT_SIZE - pos)
            data = stream.read(n)
            require(len(data) == n, "系统文件读取中断")
            digest.update(data)
            yield pos, data
        require(not stream.read(1) and digest.hexdigest() == ROOT_SHA, "系统内容与 macOS 27.3 不符")


def describe(folder):
    files = {}
    for name, limit in BOARD.items():
        data = probe.regular(folder / name, limit, exact=False)
        files[name] = [len(data), probe.digest(data)]
    return dict(TARGET, files=files)


def board(folder, key, *, online=False, pinned=None):
    require(type(online) is bool and (online or folder is not None), "离线验证需要指定安装盘")
    require(pinned is None or (online and type(pinned) is str and re.fullmatch("[0-9a-f]{64}", pinned)),
            "无效的安装版本")
    channel = "first-" + pinned if pinned else "first"

    # Never send credentials, account data or the signed private overlay to a server.
    def fetch(name, limit, exact=None):
        nonlocal channel
        try:
            with update._source(update.REPO, channel, None if online else folder, name, limit, exact) as src:
                data = src.read((exact or limit) + 1)
        except update._Unpublished as ex:
            if name == "manifest.json" and channel != "first":
                channel = "first"
                return fetch(name, limit, exact)
            raise ValueError("仓库还没有首装组件，请使用本地安装盘") from ex
        require(0 < len(data) <= limit and (exact is None or len(data) == exact), "组件长度不符")
        return data

    raw = fetch("manifest.json", update.MAX_MANIFEST)
    require(not pinned or probe.digest(raw) == pinned, "原安装版本不可用，请勿更换版本续装")
    sig = fetch("manifest.sig", 64, 64)
    update._authenticate(raw, sig, key)
    doc = json.loads(raw, object_pairs_hook=update._unique)
    require(
        type(doc) is dict
        and raw == update._canonical(doc)
        and {k: v for k, v in doc.items() if k != "files"} == TARGET
        and type(doc.get("files")) is dict
        and set(doc["files"]) == set(BOARD),
        "首装清单不匹配",
    )
    result = {}
    for name, limit in BOARD.items():
        pair = doc["files"][name]
        require(
            type(pair) is list
            and len(pair) == 2
            and type(pair[0]) is int
            and 0 < pair[0] <= limit
            and type(pair[1]) is str
            and re.fullmatch("[0-9a-f]{64}", pair[1]),
            "组件索引无效",
        )
    if online:
        import iceland_rebuild
        return raw, sig, iceland_rebuild.rebuild(channel, "first", raw, key)
    for name, limit in BOARD.items():
        pair = doc["files"][name]
        data = fetch(name, limit, pair[0])
        require(probe.digest(data) == pair[1], "组件校验失败")
        result[name] = data
    return raw, sig, result


def verify(folder, key, original, progress, *, online=False, expected=None):
    folder = Path(folder)
    require(folder.is_dir() and not folder.is_symlink(), "请选择本机制作的 Iceland-Install 安装盘")
    progress("正在验证引导和维护组件…")
    raw, sig, parts = board(folder, key, online=online)
    template, kit = parts["template.bin"], parts["resident.img"]
    th = probe.digest(template)
    require(kit.startswith(b"ANDROID!"), "维护组件不是兼容的 Linux 启动包")
    boot.verify_template(template, template_sha256=th, kit_size=len(kit), kit_sha256=probe.digest(kit))
    target = boot.build(
        original["boot_a"],
        original["boot_b"],
        template,
        template_sha256=th,
        boot_a_sha256=probe.digest(original["boot_a"]),
        boot_b_sha256=probe.digest(original["boot_b"]),
        slot=original["slot"],
        successful=original["successful"],
        unlocked=original["unlocked"],
    )
    seed = boot.extract_seed(template, template_sha256=th)
    progress("正在校验个人数据卷…")
    metadata = probe.regular(folder / "metadata.bin", clean.META_BYTES)
    present = probe.regular(folder / "present.bin", clean.MAX_PRESENT, exact=False)
    profile = clean.validate(seed, clean.root_header(), metadata, present)
    checksum = personal_digest(profile)
    require(probe.regular(folder / "personal.sha256", len(checksum)) == checksum,
            "个人数据卷校验失败，请用原来的 Mac 重新制作安装盘")
    identity = probe.digest(raw + sig + update._canonical(profile))
    require(expected is None or expected == identity, "安装来源已更换，请重新确认")
    for pos, data in root_blocks(folder):
        if pos % (256 << 20) == 0:
            progress(f"正在验证 macOS 27.3   {(pos + len(data)) * 100 // ROOT_SIZE}%")
    return Media(folder, raw, sig, kit, metadata, present, target, identity, checksum[:10].decode().upper())
