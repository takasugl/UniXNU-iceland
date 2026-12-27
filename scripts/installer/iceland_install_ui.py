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
    if app.model.get("resume") and not app.model.get("local_resume"):
        app.footer("使用原安装盘", "skip")
    elif app.ip and (app.preview or (app.operator and online.available())):
        app.footer("先校时" if wrong_time else "继续", "correct" if wrong_time else "continue-online",
                   extra="" if app.model.get("local_resume") else "使用 U 盘", extra_key="skip")
    elif app.model.get("local_resume"):
        if not app.busy:
            app.button((296, 968, 569, 1066), "上一步", "back")
            message = "请使用包含原本机组件的启动助手" if app.ip else "请连接 Wi-Fi 继续上次安装"
            app.text(848, 1017, message, 28, GRAY, "mm")
    else:
        app.footer("使用安装 U 盘", "skip")
        if app.ip and app.operator and app.networks and not app.busy and not app.message:
            app.text(848, 1128, "缺少联网工具或本机组件，仍可使用已制作的安装 U 盘。", 25, GRAY, "mm")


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
    direct = app.choice == "direct"
    app.title(
        "确认安装" if ready else "查看安装方案",
        "Android 约 169 GB   ·   macOS 个人空间约 304 GB   ·   默认启动 macOS"
        if direct else
        f"请核对 Mac 显示的安装盘编号  {app.package['code']}。安装期间不要拔下 U 盘。"
        if ready else "当前仅可预览，不会更改平板。",
    )
    app.summary(
        [
            ("将清空", "bad", "全部 Android 个人文件、账户和应用"),
            ("将保留", "info", "Android 系统与原有槽位"),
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
