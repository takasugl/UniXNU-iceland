# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The original-Android path of the touch wizard. Navigation always stays inline."""

import iceland_fresh as fresh
import iceland_online as online
from iceland_layout import require

BLUE = "#275ee7"
GRAY = "#63738a"
INK = "#162239"
FIELDS = dict(name="账户名", password="登录密码", repeat="再次输入密码")


def clear(app):
    app.account.clear()
    app.editing = None
    app.secret = ""
    app.erasure = False


def wireless(app, wrong_time):
    local_resume = app.model.get("local_resume")
    if app.model.get("resume") and not local_resume:
        app.footer("使用原安装盘", "skip")
        return
    if app.busy:
        return
    if not local_resume and not app.writable():
        app.footer("预览安装方案" if app.ip else "暂不联网，查看方案",
                   "preview-online" if app.ip else "preview-offline")
        return
    if app.ip:
        writable = app.writable()
        if writable and online.available():
            app.footer("先校时" if wrong_time else "继续联网安装", "correct" if wrong_time else "continue-online",
                       extra="" if local_resume else "离线安装", extra_key="skip")
            return
    app.button((296, 968, 569, 1066), "上一步", "back")
    if local_resume:
        message = "请使用包含原本机组件的启动助手" if app.ip else "请连接 Wi-Fi 继续上次安装"
    else:
        message = "联网安装需要完整版启动助手" if app.ip else "请在上方选择 Wi-Fi"
        app.button((1127, 968, 1400, 1066), "离线安装", "skip")
    app.text(848, 1017, message, 26, GRAY, "mm", limit=500)


def account(app):
    app.title("创建 macOS 管理员", "仅在这台平板上创建。首次登录时请使用这个账户和密码。")
    for x, code, title in ((312, "zh_CN", "简体中文 · 中国"), (864, "en_US", "English · United States")):
        app.button((x, 377, x + 520, 464), title, "region-" + code, app.region == code)
    for i, (key, title) in enumerate(FIELDS.items()):
        value = app.account.get(key, "")
        if key != "name":
            value = "•" * len(value)
        hint = "以小写字母开头" if key == "name" else "点此输入"
        app.option(495 + i * 114, title, value or hint, "field-" + key, height=98)
    app.text(848, 881, "从 GitHub 获取独立组件，从 Apple 获取系统，在本机组装。预计下载约 14 GB。", 25, GRAY, "mm")
    app.footer("检查安装条件", "verify-direct")


def capacity(size):
    return f"{size / 10**9:.2f} GB（{size / 2**30:.2f} GiB）"


def allocation(plan):
    if not plan:
        return "核对原备份后显示分区容量"
    if plan["android_bytes"] is None:
        return "空间不足，无法同时保留 Android 和 300 GiB 的 macOS 分区"
    return f"Android {plan['android_bytes'] / 2**30:.2f} GiB   ·   macOS {plan['macos_bytes'] / 2**30:g} GiB"


def checklist(model):
    plan = model["layout"]
    if model.get("capacity_only"):
        return [
            ("设备", "ok", "一加平板 3 Pro  ·  B 槽"),
            ("Android 用户分区", "info", capacity(plan["old_android_bytes"])),
            ("容量测算", "info", allocation(plan)),
            ("安装条件", "bad", "可分配空间不足" if plan["profile"] == "insufficient"
             else "此分区布局尚未通过兼容性验证"),
        ]
    resume = model.get("resume")
    return [
        ("设备", "ok", "一加平板 3 Pro  ·  B 槽  ·  " + ("中断待核对" if resume else "原厂 Android")),
        ("Android 用户分区", "info", capacity(plan["old_android_bytes"]) if plan else "等待核对原备份"),
        ("安装后", "info", allocation(plan)),
        (
            "个人数据",
            "bad" if not resume else "info",
            "首装会清空 Android 文件和应用" if not resume else "不会恢复已清除的文件",
        ),
    ]


def source(app):
    app.title(
        "安装 macOS 27.3" if not app.model.get("resume") else "继续上次安装",
        "请只接入你亲自制作的安装 U 盘。验证完成后再确认安装。",
    )
    app.rect((312, 372, 1384, 576))
    plan = app.model["layout"]
    if plan:
        android, mac = plan["android_bytes"], plan["macos_bytes"]
        split = 368 + round(952 * android / (android + mac))
        app.text(368, 428, "Android 用户分区", 30, INK, bold=True)
        app.text(1328, 428, "macOS 分区", 30, INK, "rm", bold=True)
        app.rect((368, 467, split, 490), "#35a68b", 10)
        app.rect((split + 8, 467, 1328, 490), BLUE, 10)
        app.text(368, 532, capacity(android), 25, GRAY)
        app.text(1328, 532, capacity(mac), 25, GRAY, "rm")
    else:
        app.text(848, 474, "请接入原安装盘。核对中断记录和备份后显示容量。", 28, INK, "mm")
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
    direct = app.choice == "direct"
    plan = (app.package or {}).get("layout") or app.model["layout"]
    if direct and not ready:
        app.title("安装方案预览", "本次只做检查，不下载系统、不写入机身。正式首装需要 Wi-Fi，无需 U 盘。")
        app.summary(
            [
                ("系统来源", "info", "从 Apple 获取系统，从 GitHub 获取驱动组件"),
                ("分配容量", "info", allocation(plan)),
                ("macOS 系统盘", "info", "299 GiB 逻辑盘，系统和个人文件共享空间"),
                ("个人数据", "bad", "正式安装会清空 Android 用户数据，请先另行备份"),
            ],
            365,
        )
        app.text(848, 854, "正式安装将保留 Android，添加开机菜单，默认进入 macOS。", 26, GRAY, "mm")
        app.footer("完成只读检查", "finish")
        return
    app.title(
        "确认安装" if ready else "查看安装方案",
        allocation(plan) + "   ·   默认启动 macOS"
        if direct else
        f"请核对 Mac 显示的安装盘编号  {app.package['code']}。安装期间不要拔下 U 盘。"
        if ready else "当前仅可预览，不会更改平板。",
    )
    app.summary(
        [
            ("将清空", "bad", "全部 Android 个人文件、账户和应用"),
            ("将保留", "info", "Android 系统与原有槽位"),
            ("分配容量", "info", allocation(plan)) if not direct else
            ("将安装", "info", "macOS、启动菜单和机身维护入口"),
            ("先备份", "info", "机身保存原厂引导和分区表，不含个人文件" if direct else "原厂引导与分区表，不含个人文件"),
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
        account(app) if app.choice == "direct" else source(app)
    elif app.page == 3:
        review(app)
    else:
        app.done()


def process(app, cmd):
    require(app.model.get("fresh") and app.checked, "需要先核实原厂设备")

    def progress(message):
        app.results.put((None, message, {}))

    if cmd == "verify-direct" or (cmd == "first" and app.choice == "direct"):
        require(app.choice == "direct" and app.ip and app.writable(), "请在首装环境连接 Wi-Fi")
        checking = cmd == "verify-direct"
        require((checking and app.page == 2 and not app.package)
                or (not checking and app.page == 3 and app.erasure and app.package and app.package.get("direct")),
                "请重新确认安装方案")
        data = app.account
        require(data.get("name") and data.get("password"), "请输入账户名和密码")
        require(data["password"] == data.get("repeat"), "两次密码不一致，请重新输入")
        details = online.process(
            app.model, app.store.public_key, progress, username=data["name"], password=data["password"],
            region=app.region, confirm=None if checking else app.package,
        )
        if checking:
            return "", dict(package=details, page=3, erasure=False)
        return "系统与引导已回读。首次登录请使用刚才在平板上创建的账户。", dict(erasure=False)
    require(not app.model.get("local_resume"), "请连接 Wi-Fi 继续上次安装")
    if cmd == "verify-stock":
        require(app.page == 2 and app.choice in ("local", "cloud") and (app.ip or app.choice == "local"),
                "请选择安装来源")
        review_data = fresh.process(app.model, app.store.public_key, progress, online=app.choice == "cloud")
        return "", dict(package=review_data, page=3, erasure=False)
    require(
        cmd == "first" and app.erasure and app.writable() and app.package and app.page == 3
        and not app.package.get("direct") and app.choice in ("local", "cloud"),
        "请先确认备份和清除范围",
    )
    fresh.process(
        app.model, app.store.public_key, progress, online=app.package["online"], confirm=app.package
    )
    return "已回读系统和启动菜单。首次登录请使用制作安装盘时创建的账户。", dict(erasure=False)
