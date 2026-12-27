# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Tablet-only online install. No account fields in the network or journal APIs."""

from contextlib import contextmanager
from pathlib import Path
import iceland_clean as clean
import iceland_firstboot as boot
import iceland_fresh as fresh
import iceland_media as media
import iceland_probe as probe
import iceland_wifi as wifi
from iceland_layout import require


def tools():
    flag = Path("/etc/iceland/online-tools")
    return flag.is_file() and not flag.is_symlink() and flag.read_bytes() == b"OPD2513-online-v1"


def available():
    from iceland_rebuild import LOCAL
    return tools() and (LOCAL / 'first').is_dir()


def _inputs(model, key, progress, expected):
    import iceland_apple as apple
    import iceland_account as account
    import iceland_local as local

    require(model.get("fresh") and model.get("unlocked") and fresh.armed(), "仅支持已解锁的原厂设备")
    require(not model.get("resume") or model.get("local_resume"), "请使用原来的安装 U 盘续装")
    require(fresh.inspect() == model, "设备状态已变化，请重新检查")
    require(available(), "请使用包含本机专用组件的完整版，不能从网上下载整包")
    progress("正在确认平板安装环境…")
    local.preflight()
    account.preflight()
    apple.preflight()
    require(wifi.status(), "请先连接 Wi-Fi")
    prior = local.inspect(model)
    require(bool(prior) == bool(model.get("local_resume")), "续装记录不一致")
    progress("正在验证独立组件并在本机重建启动环境…")
    raw, sig, files = media.board(None, key, online=True, pinned=prior["source_id"] if prior else None)
    identity = probe.digest(raw)
    require(not prior or prior["source_id"] == identity, "请使用与中断前相同的签名组件")
    template, kit = files["template.bin"], files["resident.img"]
    th = probe.digest(template)
    require(kit.startswith(b"ANDROID!"), "维护环境格式无效")
    boot.verify_template(template, template_sha256=th, kit_size=len(kit), kit_sha256=probe.digest(kit))
    seed = boot.extract_seed(template, template_sha256=th)
    clean._unpack(seed)
    mirror = prior["mirror"] if prior else model["mirror"]
    progress("正在核对原厂引导和 macOS 启动菜单…")
    io, _ = local._open(model)
    if prior:
        saved = local.read_backup(io, io.identity)
        local._resume(io, saved)
        require(saved.package == identity, "原备份与安装来源不符")
        original, plan = saved.android, fresh.gpt.validate(saved.tables)
    else:
        original, plan = io.identity, model["layout"]
    review = dict(direct=True, identity=identity, mirror=mirror, session=model["session"],
                  disk=model["disk"], boot_table=model["boot_table"], layout=plan)
    require(expected is None or review == expected, "组件、容量或安装会话已变更，请重新确认")
    apple.check_source(progress)
    target = boot.build(
        original["boot_a"], original["boot_b"], template,
        template_sha256=th,
        boot_a_sha256=probe.digest(original["boot_a"]),
        boot_b_sha256=probe.digest(original["boot_b"]),
        slot=original["slot"], successful=original["successful"], unlocked=original["unlocked"],
    )
    require(target.report["write_boot_a"] is mirror, "原厂引导方案不符")
    return review, raw, sig, target, kit, seed


def process(model, key, progress, *, username, password, region, confirm=None):
    import iceland_account as account
    import iceland_apple as apple
    import iceland_local as local

    account.validate(username, password, region)
    review, raw, sig, target, kit, seed = _inputs(model, key, progress, confirm)
    if confirm is None:
        return review

    @contextmanager
    def acquire(io, saved, notify):
        require(saved.package == review["identity"], "机身备份与安装版本不符")
        for k in ("boot_a", "boot_b"):
            require(probe.digest(saved.android[k]) == target.report["original_" + k + "_sha256"],
                    "原厂备份发生变化")
        with local.workspace(io, saved) as work:
            require(apple.prepare(work, notify) == work / "ROOT.img", "系统组装位置不符")
            try:
                meta, present = account.prepare(work, seed, username, password, region, notify)
            except Exception:
                # Subprocess, plist and APFS errors can include account-specific paths.
                raise ValueError("创建本地管理员失败，请重新检查并续装") from None
            clean.validate(seed, clean.root_header(), meta, present)
            yield media.Media(work, raw, sig, kit, meta, present, target, saved.package, "")

    local.install(model, review["identity"], progress, acquire,
                  erase_android=True, change_boot_a=review["mirror"])
    return review
