# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The original-Android path of the touch wizard. Navigation always stays inline."""

import iceland_fresh as fresh
from iceland_layout import require

BLUE = "#275ee7"
GRAY = "#63738a"
INK = "#162239"


def checklist(model):
    return [
        ("设备", "ok", "一加平板 3 Pro  ·  512 GB"),
        (
            "现有系统",
            "ok",
            "检测到中断记录，需核对原备份" if model.get("resume") else "原厂 Android  ·  B 槽",
        ),
        ("安装方案", "info", "保留 Android 系统，新增 macOS 27.3"),
        (
            "个人数据",
            "bad" if not model.get("resume") else "info",
            "首装会清空 Android 文件和应用" if not model.get("resume") else "不会恢复已清除的文件",
        ),
    ]


def source(app):
    app.title(
        "安装 macOS 27.3" if not app.model.get("resume") else "继续上次安装",
        "请只接入你亲自制作的安装 U 盘。验证完成后再确认安装。",
    )
    app.rect((312, 372, 1384, 576))
    app.text(368, 428, "Android", 30, INK, bold=True)
    app.text(1328, 428, "macOS", 30, INK, "rm", bold=True)
    app.rect((368, 467, 688, 490), "#35a68b", 10)
    app.rect((696, 467, 1328, 490), BLUE, 10)
    app.text(368, 532, "约 169 GB", 25, GRAY)
    app.text(1328, 532, "个人空间约 304 GB", 25, GRAY, "rm")
    app.option(
        615, "使用安装 U 盘", "读取本地系统、个人账户和驱动", "pick-local", selected=app.choice == "local"
    )
    if app.ip:
        app.option(
            754,
            "从仓库获取驱动",
            "系统和账户仍从 U 盘读取，联网核对签名",
            "pick-cloud",
            selected=app.choice == "cloud",
        )
    else:
        app.text(848, 811, "安装时会把原厂引导备份到同一个 U 盘。", 26, GRAY, "mm")
    app.footer("检查安装文件", "verify-stock")


def review(app):
    ready = app.writable() and app.checked and app.package is not None
    app.title(
        "确认安装" if ready else "查看安装方案",
        f"请核对 Mac 显示的安装盘编号  {app.package['code']}。安装期间不要拔下 U 盘。"
        if ready else "当前仅可预览，不会更改平板。",
    )
    app.summary(
        [
            ("将清空", "bad", "全部 Android 个人文件、账户和应用"),
            ("将保留", "info", "Android 系统与原有槽位"),
            ("将安装", "info", "macOS、启动菜单和机身维护入口"),
            ("先备份", "info", "原厂引导与分区表，不含个人文件"),
        ],
        365,
    )
    if not app.busy:
        if ready:
            app.button(
                (312, 813, 1384, 907),
                ("✓  " if app.erasure else "□  ") + "我已另存个人文件，同意清空 Android 用户数据",
                "erase-consent",
            )
            app.button((296, 968, 569, 1066), "上一步", "back")
            app.button((640, 968, 1056, 1066), "安装 macOS", "first", True, app.erasure, True)
        else:
            app.footer("完成只读检查", "finish")


def show(app):
    if app.page == 2:
        source(app)
    elif app.page == 3:
        review(app)
    else:
        app.done()


def process(app, cmd):
    require(app.model.get("fresh") and app.checked, "需要先核实原厂设备")

    def progress(message):
        app.results.put((None, message, {}))

    if cmd == "verify-stock":
        require(app.choice in ("local", "cloud") and (app.ip or app.choice == "local"), "请选择安装来源")
        review_data = fresh.process(app.model, app.store.public_key, progress, online=app.choice == "cloud")
        return "", dict(package=review_data, page=3, erasure=False)
    require(
        cmd == "first" and app.erasure and app.writable() and app.package and app.page == 3,
        "请先确认备份和清除范围",
    )
    fresh.process(
        app.model, app.store.public_key, progress, online=app.package["online"], confirm=app.package
    )
    return "已回读系统和启动菜单。首次登录请使用制作安装盘时创建的账户。", dict(erasure=False)
