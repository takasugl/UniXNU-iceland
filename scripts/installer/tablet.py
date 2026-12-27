#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Iceland 0.2. Standalone landscape touch UI. --preview never accesses hardware."""

import argparse
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import math
import os
from pathlib import Path
import queue
import secrets
import subprocess
import threading
import time

from PIL import Image, ImageDraw, ImageFont
import iceland_center as center
import iceland_clock as clock
import iceland_health as health
import iceland_install_ui as first
import iceland_update as up
import iceland_wifi as wifi
from iceland_usb import mounted

W, H = 1696, 1200
HOME, WIFI, VERSIONS, REVIEW, DONE = range(5)
REBOOT_RECT = (1380, 45, 1614, 131)
HOLD_RECT = (847, 697, 1301, 779)
SYSTEM_WIDTH = 800  # Leaves 45 px after the three-character label at 28 px.


def in_hold(point):
    return bool(
        point and HOLD_RECT[0] <= point[0] <= HOLD_RECT[2] and HOLD_RECT[1] <= point[1] <= HOLD_RECT[3]
    )


ACCENT = "#275ee7"
INK = "#162239"
MUTED = "#63738a"
WHITE = "#ffffff"
SOFT = "#edf3ff"
SEP = "#e7edf4"
OK = "#147960"
ORANGE = "#ae551a"
FONT = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"
OFFLINE = Path("/opt/offline")
DEPLOY = Path("/opt/provision")
CHINA = timezone(timedelta(hours=8))


def local_now():
    return datetime.now(CHINA)


def sync_network_clock():
    """Only the join worker in the RAM wizard calls this. Never touch the RTC."""
    try:
        if os.geteuid() or center.probe._identity()["boot_environment"] != "uboot-ram":
            return False
        timestamp = clock.network_time()
        if timestamp is None:
            return False
        time.clock_settime(time.CLOCK_REALTIME, timestamp)
        return True
    except (ValueError, OSError, OverflowError, RuntimeError):
        return False


def local_timestamp(digits):
    if len(digits) != 12 or not digits.isascii() or not digits.isdigit():
        return None
    try:
        value = datetime(int(digits[:4]), *(int(digits[i : i + 2]) for i in range(4, 12, 2)), tzinfo=CHINA)
        return value.timestamp() if 2026 <= value.year <= 2099 else None
    except ValueError:
        return None


@lru_cache(maxsize=54)
def font(size):
    if Path(FONT).is_file():
        return ImageFont.truetype(FONT, size, index=2)
    for p in ("/System/Library/Fonts/STHeiti Medium.ttc", "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"):
        if Path(p).is_file():
            return ImageFont.truetype(p, size)
    raise RuntimeError("missing Chinese UI font")


def fresh_rows():
    return [(title, "wait", "等待中") for title in ("双系统", "维护空间", "引导备份", "系统更新")]


def system_line(model):
    version = "27.3" if model.get("fresh_origin") and model["active"] == 32 else "plus" + str(model["active"])
    layout = model["layout"]
    return (f"B 槽  ·  macOS {version}  ·  Data {layout['data_bytes'] / 2**30:g} GiB"
            f"  ·  Android {layout['android_bytes'] / 2**30:.2f} GiB")


def version_label(model, version):
    return "首装版本" if version == 32 and model.get("fresh_origin") else "plus" + str(version)


@lru_cache(maxsize=2)
def backdrop(welcome):
    """Keep the repeated animation frames cheap on the framebuffer."""
    sky = Image.new("RGB", (1, H))
    for y in range(H):
        t = min(1, y / 970)
        sky.putpixel((0, y), (int(228 + 19 * t), int(240 + 9 * t), 255))
    scene = sky.resize((W, H))
    if welcome:
        # Layered ice silhouettes outside the reading area.
        art = ImageDraw.Draw(scene, "RGBA")
        for tone, points in (
            (
                (179, 208, 255, 65),
                [(0, 420), (100, 466), (308, 300), (589, 603), (1305, 496), (1480, 333), (1696, 508)],
            ),
            (
                (171, 207, 255, 72),
                [(0, 612), (174, 455), (482, 662), (1290, 565), (1563, 473), (1696, 360)],
            ),
            (
                (244, 250, 255, 170),
                [(0, 498), (240, 690), (425, 572), (1312, 701), (1459, 621), (1696, 596)],
            ),
            ((248, 250, 255, 235), [(0, 803), (361, 690), (1144, 659), (1520, 788), (1696, 719)]),
        ):
            art.polygon([*points, (W, H), (0, H)], tone)
    return scene


class App:
    def __init__(self, preview=False):
        self.preview = preview
        self.live_inventory = not preview
        self.erasure = False
        self.operator = not preview and center.operator_enabled()
        self.store = None if preview else center.Store(armed=self.operator, checkpoint=self.write_progress)
        self.page = HOME
        self.choice = "keep"
        self.operation = None
        self.hold = 0
        self.short_press = False
        self.confirm_since = None
        self.message = ""
        self.rows = fresh_rows()
        self.checked = False
        self.busy = self.confirm = self.network = self.snapshot = self.package = None
        self.model = {}
        self.ssid = ""
        self.freqs = ()
        self.link_band = ""
        self.clock_synced = False
        self.ip = ""
        self.secret = ""
        self.account = {}
        self.region = "zh_CN"
        self.editing = None
        self.networks = []
        self.offset = 0
        self.shift = False
        self.hits = []
        self.results = queue.Queue()
        self.dirty = True
        self.failure = False
        self.progress = 0
        self.ram_backup = False
        self.clock_input = None
        self.usb_state = ""
        self.history = ()
        self.space_blocked = False
        self.recheck = threading.Event()
        self.displayed_usb_state = ""
        self.charge = None
        if preview:
            self.model = dict(
                active=32,
                alternate=32,
                owned=False,
                consumed=False,
                slot="b",
                boot_environment="uboot-ram",
                layout=dict(android_bytes=first.fresh.gpt.ANDROID_BYTES, macos_bytes=center.MACOS_BYTES,
                            old_android_bytes=first.fresh.gpt.OLD_ANDROID_BYTES,
                            data_bytes=center.probe.layout.DATA_BYTES),
                installed_version="plus32-gmem",
                trial=False,
                ready=False,
            )
            self.message = "离线界面演示。未连接设备。"
            self.charge = 82
            self.package = dict(version=37, directory=None)
            self.checked = True
            self.rows = [
                (t, "ok", d)
                for (t, _, _), d in zip(
                    self.rows,
                    [
                        system_line(self.model),
                        "已确认 512 MiB 空闲",
                        "内存副本已验证，重启后清除",
                        "plus37 已验证",
                    ],
                )
            ]

    def rect(self, box, fill=WHITE, r=24, border=None):
        self.d.rounded_rectangle(box, r, fill=fill, outline=border, width=2)

    def text(self, x, y, txt, size=28, color=INK, anchor="lm", limit=None, bold=False):
        f = font(size)
        s = "".join(ch for ch in str(txt) if ch.isprintable() or ch == "　")
        if limit and f.getlength(s) > limit:
            while s and f.getlength(s + "…") > limit:
                s = s[:-1]
            s += "…"
        self.d.text((x, y), s, font=f, fill=color, anchor=anchor, stroke_width=int(bold), stroke_fill=color)

    def button(self, box, label, key, primary=False, enabled=True, danger=False):
        a, b, c, d = box
        color = "#bf3b39" if danger else ACCENT
        self.rect(box, (color if primary else SOFT) if enabled else "#eff1f4", 18)
        self.text(
            (a + c) // 2,
            (b + d) // 2,
            label,
            26,
            (WHITE if primary else color) if enabled else "#8996a7",
            "mm",
            c - a - 18,
        )
        if enabled:
            self.hits.append((box, key))

    def chrome(self):
        self.rect((100, 62, 155, 117), ACCENT, 16)
        self.d.polygon([(107, 105), (126, 74), (139, 90), (144, 85), (150, 105)], WHITE)
        self.d.polygon([(119, 105), (130, 92), (140, 105)], "#a4caff")
        self.text(177, 87, "Iceland", 32, bold=True)
        self.text(315, 89, "v0.2", 23, MUTED)
        self.displayed_usb_state = self.usb_state
        if self.displayed_usb_state:
            self.text(
                100, 154, self.displayed_usb_state, 23, OK if "就绪" in self.displayed_usb_state else MUTED
            )
        fresh = self.model.get("fresh")
        third = "方案" if fresh and not self.operator else (
            "账户" if self.choice == "direct" else "安装" if fresh else "选择")
        steps = ((HOME, "检查"), (WIFI, "联网"), (VERSIONS, third), (REVIEW, "确认"), (DONE, "完成"))
        if fresh and not self.operator and not self.model.get("resume"):
            steps = ((HOME, "检查"), (WIFI, "联网"), (REVIEW, "方案"), (DONE, "完成"))
        for i, (page, caption) in enumerate(steps):
            x = 556 + (5 - len(steps)) * 65 + i * 130
            c = ACCENT if self.page == page else OK if self.page > page else "#8192ad"
            self.rect((x, 66, x + 64, 74), c if page <= self.page else "#dbe3ee", 4)
            self.text(x + 32, 104, caption, 23, c, "mm", bold=page == self.page)
        if self.charge is None:
            self.text(1340, 89, "电量未知", 23, ORANGE, "rm")
        else:
            self.text(1286, 88, str(self.charge) + "%", 24, MUTED, "rm")
            self.d.rounded_rectangle((1296, 78, 1335, 100), 6, outline=MUTED, width=2)
            self.d.rectangle((1337, 84, 1339, 93), MUTED)
            if self.charge > 5:
                self.d.rounded_rectangle(
                    (1300, 82, 1300 + int(self.charge * 0.31), 96),
                    3,
                    fill=OK if self.charge >= 30 else ORANGE,
                )
        badge = "离线演示" if self.preview else "操作模式" if self.operator else "只读测试"
        self.rect((380, 62, 518, 116), WHITE, 27)
        self.text(449, 89, badge, 23, ACCENT, "mm")
        locked = bool(self.busy or self.confirm or self.ssid or self.editing or self.clock_input is not None)
        color = "#98a5b5" if locked else "#a63434"
        self.rect(REBOOT_RECT, "#f3f6fa" if locked else WHITE, 35)
        self.d.arc((1403, 72, 1436, 105), -52, 233, fill=color, width=4)
        self.d.line((1419, 67, 1419, 87), fill=color, width=4)
        self.text(1522, 88, "退出并重启", 25, color, "mm")
        if not locked:
            self.hits.append((REBOOT_RECT, "reboot"))
        if self.ssid or self.editing or self.clock_input is not None:
            return
        if self.busy:
            self.d.line((337, 928, 1359, 928), SEP, 7)
            x = 337 + int(790 * (0.5 + 0.5 * math.sin(self.progress)))
            self.d.line((x, 928, x + 230, 928), ACCENT, 7)
            self.text(848, 1020, self.busy, 31, ACCENT, "mm", limit=1430, bold=True)
        elif self.message and self.page != DONE and not (self.page == HOME and self.failure):
            self.text(
                848,
                1128,
                self.message,
                25,
                ORANGE if self.failure else MUTED,
                "mm",
                limit=1480,
                bold=self.failure,
            )

    def title(self, heading, sub):
        self.text(848, 227, heading, 58, INK, "mm", bold=True)
        self.text(848, 311, sub, 28, MUTED, "mm", limit=1270)

    def footer(self, label, cmd, left="上一步", back="back", extra="", extra_key=""):
        if self.busy:
            return
        if left:
            self.button((296, 968, 569, 1066), left, back)
        self.button((640, 968, 1056, 1066), label, cmd, True)
        if extra:
            self.button((1127, 968, 1400, 1066), extra, extra_key)

    def summary(self, rows, top=400):
        h = 106
        self.rect((312, top, 1384, top + h * len(rows)), WHITE, 32)
        for i, (name, state, value) in enumerate(rows):
            y = top + i * h + 53
            if i:
                self.d.line((382, y - 53, 1344, y - 53), SEP, 2)
            x = 368
            c = {"ok": OK, "bad": ORANGE, "wait": "#99a7bd", "run": ACCENT, "info": ACCENT}[state]
            self.d.ellipse((x - 15, y - 15, x + 15, y + 15), c if state != "wait" else SEP)
            if state == "ok":
                self.d.line([(x - 8, y - 1), (x - 2, y + 6), (x + 9, y - 7)], WHITE, 4, joint="curve")
            elif state == "bad":
                self.text(x, y, "!", 23, WHITE, "mm", bold=True)
            elif state != "wait":
                self.d.ellipse((x - 5, y - 5, x + 5, y + 5), WHITE)
            self.text(408, y, name, 28, INK, bold=True)
            self.text(1337, y, value, 26, MUTED if state == "ok" else c, "rm",
                      limit=SYSTEM_WIDTH if name == "双系统" else 720)

    def writable(self):
        m = self.model
        if m.get("capacity_only"):
            return False
        if m.get("fresh"):
            return bool(self.operator and m.get("unlocked") and first.fresh.armed())
        return bool(
            self.operator
            and m
            and m.get("slot") == "b"
            and m.get("boot_environment") == "uboot-ram"
            and not m.get("occupied")
        )

    def overview(self):
        m = self.model
        if m.get("capacity_only"):
            self.title("本机容量检查", "仅显示分区测算结果，未更改机身。")
            self.summary(self.rows, 404)
            self.text(848, 894, "保留现有 Android。请从右上角退出并重启。", 26, MUTED, "mm")
            self.footer("重新检查", "probe", left="")
            return
        if self.failure:
            # Present the reason and recovery in place. A failed check must
            # never lead to a second page containing the same list.
            blocked = next((label for label, state, _ in self.rows if state == "bad"), "")
            title = (
                "维护空间已被占用"
                if blocked == "维护空间" and self.space_blocked
                else (blocked + "检查未通过" if blocked else "操作未完成")
            )
            self.text(848, 254, title, 56, INK, "mm", bold=True)
            self.text(848, 342, self.message, 28, ORANGE, "mm", limit=1390)
            self.summary(self.rows, 414)
            if self.space_blocked:
                hint = (
                    "请保持 USB 连接，电脑可以直接检查这块空间。"
                    if self.usb_state == "USB 诊断就绪"
                    else "需要先查清空间用途。可以从右上角退出，继续使用原系统。"
                )
            else:
                hint = "解决上面的问题后再重新检查。"
            self.text(848, 902, hint, 26, MUTED, "mm")
            self.footer("重新检查", "probe", left="")
            return
        self.text(848, 235, "你好", 94, ACCENT, "mm", bold=True)
        self.text(
            848,
            351,
            "在一加平板上安装 macOS" if m.get("fresh") else "欢迎使用 Iceland 安装与维护向导",
            39,
            INK,
            "mm",
            bold=True,
        )
        subtitle = "OnePlus Pad 3 Pro     ·     OPD2513     ·     macOS 27.3"
        if self.checked:
            subtitle = (
                "检查通过，可以继续。" if self.operator else "检查通过，可以预览安装方案。本次不会写入机身。"
            )
            if m.get("trial"):
                subtitle = "有一个试用版本等待处理。"
            if m.get("fresh"):
                subtitle = (
                    "首次安装前，请把 Android 个人文件另存到其他设备。"
                    if self.writable()
                    else "原厂设备已识别。本次只能预览安装流程。"
                )
        self.text(848, 420, subtitle, 26, MUTED, "mm")
        self.summary(self.rows, 473)
        if self.checked:
            self.footer("选择试用结果" if m.get("trial") else "继续", "advance", left="")
        else:
            self.footer("重新检查", "probe", left="")

    def option(self, y, label, detail, cmd, enabled=True, selected=False, height=115):
        middle = y + height // 2
        self.rect((312, y, 1384, y + height), SOFT if selected else WHITE, 24, ACCENT if selected else None)
        self.text(356, middle, label, 29, ACCENT if selected else INK, bold=True, limit=470)
        self.text(1282, middle, detail, 24, MUTED, "rm", limit=445)
        if enabled:
            if selected:
                self.d.ellipse((1310, middle - 17, 1344, middle + 17), ACCENT)
                self.d.line([(1318, middle), (1325, middle + 7), (1337, middle - 7)], WHITE, 4, joint="curve")
            else:
                self.d.line([(1320, middle - 10), (1331, middle), (1320, middle + 10)], ACCENT, 4)
            self.hits.append(((312, y, 1384, y + height), cmd))

    def wireless(self):
        now = local_now()
        wrong_time = not 2026 <= now.year <= 2099
        self.title(
            "连接 Wi-Fi",
            "上次安装使用了外接安装盘，请继续使用原盘。"
            if self.model.get("resume") and not self.model.get("local_resume")
            else "连接后自动校时。也可以暂不联网，直接查看分区和双系统方案。"
            if self.model.get("fresh") and not self.operator
            else "连接后自动校时，从网上获取系统和驱动。请保持供电。"
            if self.model.get("fresh") and first.online.available()
            else "连接后自动校时。联网安装需要完整版启动助手。"
            if self.model.get("fresh")
            else "连接后可以检查更新。也可以跳过，使用本地已验证的版本。"
            if self.package
            else "连接后可以检查更新。也可以跳过，从 U 盘读取更新。",
        )
        self.text(
            324,
            400,
            "已连接  " + (self.link_band or self.ip) if self.ip else "附近的网络",
            26,
            OK if self.ip else INK,
            bold=True,
        )
        self.button((1137, 355, 1384, 439), "重新扫描", "scan", enabled=not self.busy)
        if self.ip:
            self.button(
                (720, 355, 1105, 439),
                "时间异常，请校时" if wrong_time else now.strftime("%m-%d  %H:%M") +
                ("  已自动校时" if self.clock_synced else "  手动校时"),
                "clock",
                enabled=not self.busy,
            )
        for n, net in enumerate(self.networks[self.offset : self.offset + 3]):
            enabled = net["security"] == wifi.WPA2
            self.option(
                467 + n * 135,
                net["ssid"],
                "   ·   ".join(filter(None, (wifi.band(net),
                    str(net["signal"]) + " dBm" if enabled else "仅支持 WPA2 个人版"))),
                "net" + str(self.offset + n),
                enabled,
            )
        if not self.networks:
            self.rect((312, 470, 1384, 824), WHITE, 28)
            label = (
                "正在查找附近的网络"
                if self.operation == "scan"
                else "已连接 Wi-Fi"
                if self.ip
                else "未找到可用网络"
            )
            self.text(848, 590, label, 36, INK, "mm", bold=True)
            self.text(
                848,
                672,
                "请检查路由器，再点「重新扫描」。" if not self.ip else
                "已获取网络地址。",
                26,
                MUTED,
                "mm",
            )
        if self.offset:
            self.button((362, 866, 622, 936), "上一页", "prev")
        if self.offset + 3 < len(self.networks):
            self.button((1066, 866, 1326, 936), "下一页", "next")
        if self.model.get("fresh"):
            first.wireless(self, wrong_time)
            return
        self.footer(
            ("先校时再检查更新" if wrong_time else "检查更新并继续") if self.ip else "跳过联网",
            ("correct" if wrong_time else "check") if self.ip else "skip",
            extra="离线继续" if self.ip else "",
            extra_key="skip",
        )

    def clock_panel(self):
        self.title("核对当前时间", "请输入北京时间，用于验证更新网站的证书。只调整本次维护环境的时间。")
        digits = self.clock_input.ljust(12, "—")
        self.rect((392, 380, 1304, 524), WHITE, 32)
        self.text(
            848,
            450,
            f"{digits[:4]} 年  {digits[4:6]} 月  {digits[6:8]} 日     {digits[8:10]} : {digits[10:]}",
            40,
            INK,
            "mm",
        )
        for index, digit in enumerate("1234567890"):
            x, y = 392 + (index % 5) * 186, 558 + (index // 5) * 137
            self.button((x, y, x + 168, y + 114), digit, "digit" + digit, enabled=len(self.clock_input) < 12)
        valid = local_timestamp(self.clock_input) is not None
        if len(self.clock_input) == 12 and not valid:
            self.text(848, 883, "请检查日期和时间，使用 24 小时制。", 26, ORANGE, "mm")
        self.button((296, 968, 569, 1066), "取消", "dismiss")
        self.button((640, 968, 1056, 1066), "应用时间", "apply-clock", True, valid)
        self.button((1127, 968, 1400, 1066), "删除", "erase", enabled=bool(self.clock_input))

    def choices(self):
        ready = self.model.get("ready")
        active = self.model.get("active", 32)
        choices = []
        if self.network:
            choices.append(("download", "在线版 plus" + str(self.network["version"]), "下载并验证后才可继续"))
        if self.package:
            choices.append(
                (
                    "candidate",
                    "试用 plus" + str(self.package["version"]),
                    "仅试用一次，确认后才保留" if ready else "安装维护入口，并试用一次新版",
                )
            )
        choices.append(
            (
                "keep",
                "保留首装版本"
                if self.model.get("fresh_origin") and active == 32
                else "保留 plus" + str(active)
                if ready
                else "只安装维护入口",
                "无需更改" if ready else "继续使用当前的 plus" + str(active),
            )
        )
        if (not OFFLINE.is_dir() or self.model.get("fresh_origin")) and not self.preview:
            choices.append(("usb", "从 U 盘读取", "选择已签名的离线更新"))
        return choices

    def versions(self):
        m = self.model
        installed = m.get("ready")
        editable = self.writable() and self.checked and installed
        if m.get("trial"):
            version = "plus" + str(m["alternate"])
            consumed = m.get("consumed")
            self.title(
                "是否保留 " + version + "？" if consumed else version + " 已准备就绪",
                "确认前请先检查桌面、输入和文件。"
                if consumed
                else "从右上角退出并重启，下一次打开 macOS 即可试用。",
            )
            if consumed:
                self.option(437, "保留 " + version, "设为默认启动版本", "confirm", editable)
            self.option(
                589 if consumed else 437,
                "取消试用",
                "继续使用 " + version_label(m, m["active"]),
                "cancel",
                editable,
            )
            if not self.busy:
                self.button((296, 968, 569, 1066), "上一步", "home")
            return
        self.title(
            "选择维护方案",
            "维护入口会出现在开机菜单。两个系统的数据和分区大小都会保留。"
            if not installed
            else "试用只影响下一次开机。确认保留后，新版才会成为默认版本。",
        )
        choices = self.choices()
        compact = editable and len(choices) > 3
        for i, (key, label, detail) in enumerate(choices):
            self.option(
                367 + (108 if compact else 134) * i,
                label,
                detail,
                "pick-" + key,
                selected=self.choice == key,
                height=96 if compact else 115,
            )
        if editable:
            actions = []
            if m.get("alternate", 32) != m["active"]:
                actions.append(("切回 " + version_label(m, m["alternate"]), "rollback"))
            if m["active"] != 32 and m.get("alternate", 32) != 32:
                actions.append(("恢复首装版本" if m.get("fresh_origin") else "恢复内置 plus32", "factory"))
            if not m.get("fresh_origin"):
                if self.snapshot and self.snapshot[2]:
                    actions.append(("恢复原版菜单", "uninstall"))
                else:
                    actions.append(("备份引导到 U 盘", "external"))
            if not actions:
                self.footer(
                    {"download": "下载并验证", "usb": "读取并验证"}.get(self.choice, "继续"), "review"
                )
                return
            width = (1072 - 20 * (len(actions) - 1)) // len(actions)
            for i, (label, key) in enumerate(actions):
                x = 312 + i * (width + 20)
                self.button((x, 824, x + width, 910), label, key)
        next_label = {"download": "下载并验证", "usb": "读取并验证"}.get(self.choice, "继续")
        self.footer(next_label, "review")

    def plan(self):
        ready = self.model.get("ready")
        if self.choice == "candidate" and self.package:
            return "stage" if ready else "deploy"
        return "keep" if ready else "install"

    def review(self):
        cmd = self.plan()
        version = self.package["version"] if cmd in ("stage", "deploy") else self.model["active"]
        label = {
            "install": "添加开机维护入口",
            "deploy": "添加入口并试用新版",
            "stage": "试用新版本",
            "keep": "保留当前版本",
        }[cmd]
        installed = self.model.get("ready")
        readonly = not self.writable()
        self.title(
            "确认方案",
            "只读测试到这里为止，不能写入机身。" if readonly else "请核对要更改的内容和保留的数据。",
        )
        durable = bool(self.snapshot and self.snapshot[2])
        snapshot = (
            ("已验证 U 盘副本" if durable else "正式安装前需备份到 U 盘")
            if not installed
            else "保留上次确认的引导"
        )
        self.summary(
            [
                ("操作", "info", label),
                (
                    "macOS",
                    "info",
                    version_label(self.model, version)
                    + ("  ·  计划试用一次" if cmd in ("stage", "deploy") else ""),
                ),
                ("保留", "ok", "Android、macOS 数据和当前分区"),
                ("引导备份", "ok" if durable or installed else "info", snapshot),
            ]
        )
        if readonly or cmd == "keep":
            self.footer("完成只读检查" if readonly else "完成", "finish")
        elif not installed and not durable:
            self.footer("备份到 U 盘", "external")
        else:
            self.footer(
                {"stage": "准备试用", "install": "安装维护入口", "deploy": "安装并准备试用"}[cmd], cmd
            )

    def done(self):
        readonly = not self.operator
        if self.model.get("fresh"):
            readonly = not self.writable()
        self.d.ellipse((771, 235, 925, 389), OK)
        self.d.line([(813, 309), (840, 339), (886, 283)], WHITE, 13, joint="curve")
        title = "只读检查完成" if readonly else "操作完成"
        self.text(848, 499, title, 56, INK, "mm", bold=True)
        self.text(
            848,
            606,
            self.message or ("未更改机身系统。" if readonly else "请确认引导结果。"),
            29,
            ORANGE if self.failure else MUTED,
            "mm",
            limit=1330,
        )
        self.text(
            848,
            704,
            "点右上角「退出并重启」返回原系统。"
            if self.model.get("fresh") and readonly
            else "点右上角「退出并重启」，默认进入 macOS。"
            if self.model.get("fresh")
            else "点右上角「退出并重启」即可返回 macOS。"
            if not self.model.get("trial")
            else "点右上角「退出并重启」开始试用。试用后请回到维护中心确认。",
            27,
            MUTED,
            "mm",
        )
        if not self.busy:
            self.button((296, 968, 569, 1066), "回到欢迎页", "home")

    def pages(self):
        if self.model.get("fresh") and self.page >= VERSIONS:
            return first.show(self)
        (self.overview, self.wireless, self.versions, self.review, self.done)[self.page]()

    def keyboard(self):
        self.rect((250, 157, 1446, 1035))
        radio = wifi.band({"freqs": self.freqs})
        title = first.FIELDS.get(self.editing, self.ssid)
        self.text(310, 229, title, 34, bold=True, limit=795 if radio else 1030)
        if radio:
            self.text(1382, 229, radio, 27, ACCENT, "rm", bold=True)
        self.rect((306, 283, 1382, 378), "#f3f6fb", 16)
        value = self.secret if self.editing == "name" else "•" * len(self.secret)
        hint = "最多 32 位，小写字母开头，可用数字、下划线和短横线" if self.editing == "name" else (
            "请输入密码" if self.editing else "Wi-Fi 密码")
        self.text(330, 331, value or hint, 27, MUTED, limit=1000)
        lines = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm,./", "-=[]\\;'\x60"]
        if self.shift:
            lines = ["!@#$%^&*()", "QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM<>?", '_+{}|:"~']
        for r, chars in enumerate(lines):
            start = 846 - len(chars) * 53
            for n, ch in enumerate(chars):
                x, y = start + n * 106, 412 + r * 92
                self.button((x, y, x + 96, y + 78), ch, "type" + ch)
        for n, (name, cmd) in enumerate(
            [
                ("取消", "dismiss"),
                ("小写" if self.shift else "大写 / 符号", "shift"),
                ("空格", "type "),
                ("删除", "delete"),
                ("完成", "save-field") if self.editing else ("加入", "join"),
            ]
        ):
            x = 295 + n * 219
            self.button((x, 906, x + 205, 990), name, cmd, n == 4, n != 4 or bool(self.editing) or len(self.secret) >= 8)

    def draw(self):
        self.canvas = backdrop(self.page == HOME).copy()
        self.d = ImageDraw.Draw(self.canvas)
        self.hits = []
        self.chrome()
        if self.clock_input is not None:
            self.hits = []
            self.clock_panel()
        elif self.ssid or self.editing:
            self.hits = []
            self.keyboard()
        else:
            self.pages()
        if self.confirm:
            self.hits = []
            self.canvas = Image.blend(self.canvas, Image.new("RGB", (W, H), "#0d2240"), 0.43)
            self.d = ImageDraw.Draw(self.canvas)
            self.rect((331, 366, 1365, 834), WHITE, 38)
            self.text(395, 454, self.confirm[1], 40, bold=True)
            for i, line in enumerate(self.confirm[2]):
                self.text(395, 534 + i * 52, line, 26, MUTED, limit=896)
            self.button((392, 697, 806, 779), "取消", "dismiss")
            if self.needs_hold():
                l, t, r, b = HOLD_RECT
                self.rect(HOLD_RECT, "#b73838" if self.confirm[0] in ("reboot", "first") else ACCENT, 18)
                if self.hold:
                    self.d.rounded_rectangle((l, t, l + int((r - l) * self.hold), b), 16, fill=OK)
                hint = (
                    "松开以确认"
                    if self.hold >= 1
                    else "请按满 2 秒后松开"
                    if self.short_press
                    else "按住 2 秒后松开"
                )
                self.text((l + r) // 2, (t + b) // 2, hint, 26, WHITE, "mm")
                self.hits.append((HOLD_RECT, "accept"))
            else:
                self.button(HOLD_RECT, self.confirm[3], "accept", True)
        if self.busy:
            self.hits = []
        self.dirty = False
        return self.canvas

    def needs_hold(self):
        return bool(self.confirm and self.confirm[0] in WRITES | {"reboot"})

    def press_animation(self, contact):
        amount = 0
        if contact and self.needs_hold() and in_hold(contact[:2]):
            amount = min(1, contact[2] / 2)
        if abs(self.hold - amount) > 0.045 or (self.hold != amount and amount in (0, 1)):
            self.hold = amount
            self.dirty = True

    def tap(self, x, y, held=0, origin=None):
        if self.busy or self.dirty:
            return
        for (left, top, right, bottom), cmd in reversed(self.hits):
            if left <= x <= right and top <= y <= bottom:
                self.action(cmd, held, origin)
                return

    def action(self, cmd, held=0, origin=None):
        if self.busy or self.dirty or cmd not in {key for box, key in self.hits}:
            return
        self.dirty = True
        if cmd not in WARNINGS and cmd not in ("accept", "dismiss"):
            self.failure = False
            self.message = ""
        self.hold = 0
        if cmd == "dismiss":
            self.ssid = self.secret = ""
            self.freqs = ()
            self.editing = None
            self.clock_input = None
            self.confirm = None
        elif cmd in ("clock", "correct"):
            self.clock_input = ""
        elif cmd.startswith("digit"):
            self.clock_input += cmd[-1]
        elif cmd == "erase":
            self.clock_input = self.clock_input[:-1]
        elif cmd == "apply-clock":
            timestamp = local_timestamp(self.clock_input)
            self.clock_input = None
            if self.preview:
                self.message = "离线演示，未调整时间。"
                return
            try:
                center.require(
                    self.checked
                    and timestamp is not None
                    and os.geteuid() == 0
                    and center.probe._identity()["boot_environment"] == "uboot-ram",
                    "无法确认启动环境",
                )
                # Leave the RTC and HTTPS verification unchanged.
                time.clock_settime(time.CLOCK_REALTIME, timestamp)
                self.clock_synced = False
                self.message = "已手动校时。"
            except (ValueError, OSError, OverflowError):
                self.failure = True
                self.message = "无法校时，仍可离线继续。"
        elif cmd == "advance":
            if self.model.get("trial"):
                self.page = VERSIONS
            else:
                self.page = WIFI
                if not self.ip:
                    self.start("scan")
        elif cmd in ("preview-online", "preview-offline"):
            first.clear(self)
            self.network = self.package = None
            self.page = REVIEW
            self.choice = "direct"
        elif cmd == "continue-online":
            first.clear(self)
            self.network = self.package = None
            self.page = VERSIONS
            self.choice = "direct"
        elif cmd.startswith("region-"):
            self.region = cmd[7:]
        elif cmd.startswith("field-"):
            self.editing = cmd[6:]
            self.secret = self.account.get("name", "") if self.editing == "name" else ""
            self.shift = False
        elif cmd == "save-field":
            self.account[self.editing] = self.secret
            self.secret = ""
            self.editing = None
        elif cmd == "skip":
            self.network = None
            self.page = VERSIONS
            self.choice = "local" if self.model.get("fresh") else "keep"
        elif cmd == "erase-consent":
            self.erasure = not self.erasure
        elif cmd == "home":
            if self.page == DONE:
                self.start("probe")
            else:
                self.page = HOME
        elif cmd == "back":
            if self.model.get("fresh"):
                first.clear(self)
                self.package = None
            if self.page == REVIEW and self.choice == "direct" and not self.writable():
                self.page = WIFI
            else:
                self.page = {WIFI: HOME, VERSIONS: WIFI, REVIEW: VERSIONS}[self.page]
        elif cmd.startswith("pick-"):
            self.choice = cmd[5:]
        elif cmd == "review":
            if self.choice in ("usb", "download"):
                self.start("offline" if self.choice == "usb" else "online")
            else:
                self.page = REVIEW
        elif cmd == "finish":
            self.page = DONE
            self.message = "检查已完成。未写入机身。" if not self.writable() else "已保留原来的启动设置。"
        elif cmd in ("next", "prev"):
            self.offset += 3 if cmd == "next" else -3
        elif cmd.startswith("net"):
            net = self.networks[int(cmd[3:])]
            self.ssid = net["ssid"]
            self.freqs = net.get("freqs", ())
            self.secret = ""
            self.shift = False
        elif cmd == "shift":
            self.shift = not self.shift
        elif cmd.startswith("type"):
            self.secret = (self.secret + cmd[4:])[:32 if self.editing == "name" else 64]
        elif cmd == "delete":
            self.secret = self.secret[:-1]
        elif cmd in WARNINGS:
            self.confirm = (cmd, *WARNINGS[cmd])
            if cmd == "factory" and self.model.get("fresh_origin"):
                self.confirm = (cmd, "恢复内置的首装版本？", self.confirm[2], self.confirm[3])
            if cmd == "first" and self.package and not self.package.get("mirror"):
                self.confirm = (
                    cmd,
                    self.confirm[1],
                    [self.confirm[2][0], "保留 boot_a，更新 boot_b，仍使用 B 槽。", self.confirm[2][2]],
                    self.confirm[3],
                )
            self.confirm_since = None
            self.short_press = False
        else:
            if cmd == "accept":
                if self.needs_hold() and not (
                    held >= 2
                    and in_hold(origin)
                    and self.confirm_since is not None
                    and time.monotonic() - self.confirm_since >= held
                ):
                    self.short_press = True
                    return
                cmd = self.confirm[0]
                self.confirm = None
                self.failure = False
                self.message = ""
            self.start(cmd)

    def start(self, cmd):
        if self.busy:
            return
        args = (cmd, self.ssid, self.secret, self.freqs)
        self.ssid = self.secret = ""
        self.freqs = ()
        self.dirty = True
        if self.preview:
            self.message = "离线演示，未执行操作。"
            return
        self.operation = cmd
        if cmd == "probe":
            first.clear(self)
            self.page = HOME
            self.failure = False
            self.message = ""
            self.space_blocked = False
            self.checked = False
            self.snapshot = None
            self.rows = fresh_rows()
            self.model = {}
            self.network = self.package = None
            self.choice = "keep"
        if cmd == "scan":
            self.networks = []
            self.offset = 0
        if cmd == "check":
            self.network = None
        if cmd == "join":
            self.ip = self.link_band = ""
            self.clock_synced = False
        if cmd == "external":
            self.snapshot = None
        self.busy = BUSY.get(cmd, "正在处理，请勿断电或移除设备…")
        threading.Thread(target=self.execute, args=args, daemon=True).start()

    def execute(self, cmd, ssid, password, freqs=()):
        try:
            message, changes = self.work(cmd, ssid, password, freqs)
            self.results.put((False, message, changes))
        except Exception as exc:
            # Never expose subprocess output, argument lists, SSIDs or credentials.
            safe = isinstance(exc, (ValueError, up.UpdateError)) and cmd != "join"
            if isinstance(exc, wifi.WifiError):
                safe = True
            message = str(exc)[:120] if safe else "操作未完成，请检查设备连接后重新检测。"
            if cmd in WRITES:
                message = "请重新检测当前状态。" + message
            self.results.put((True, message, {}))
        finally:
            password = ""

    def write_progress(self, event):
        status = {
            "proof": "已验证安装记录，正在备份原引导…",
            "backup-evidence": "原引导已备份，正在安装维护环境…",
            "kit": "维护环境已回读，正在核对启动设置…",
            "owner": "维护区已就绪，正在更新开机菜单…",
            "install-loader": "开机菜单已写入，正在复查引导…",
            "inactive-image": "启动包已回读，正在核对试用版本…",
            "trial-ticket": "试用信息已写入，正在确认启动顺序…",
        }
        if event in status:
            self.results.put((None, status[event], {}))

    def receive(self):
        try:
            failure, message, changes = self.results.get_nowait()
        except queue.Empty:
            return
        self.dirty = True
        if failure is None:
            self.busy = message
            self.__dict__.update(changes)
            return
        self.failure, self.message = failure, message
        self.__dict__.update(changes)
        self.busy = None
        cmd = self.operation
        self.operation = None
        if cmd in ("first", "reboot") or (cmd == "verify-direct" and self.failure):
            first.clear(self)
        if cmd == "probe":
            # Keep only fixed event codes. They live for this RAM session.
            events = ("device", "space", "backup", "update")
            failed = next((events[i] for i, (_, state, _) in enumerate(self.rows) if state == "bad"), "probe")
            if self.model.get("capacity_only"):
                insufficient = self.model["layout"]["profile"] == "insufficient"
                outcome = "capacity-insufficient" if insufficient else "layout-unqualified"
            elif self.space_blocked:
                outcome = "space-occupied"
            else:
                outcome = failed + "-failed" if self.failure else "probe-ok"
            self.history = (*self.history[-11:], outcome)
        elif cmd in ("scan", "join", "check", "online", "offline"):
            self.history = (*self.history[-11:], cmd + ("-failed" if self.failure else "-ok"))
        if self.failure:
            if cmd in ("online", "offline"):
                self.choice = "keep"
            if cmd in WRITES:
                self.checked = False
                self.model = {}
                self.rows = fresh_rows()
                self.snapshot = self.package = self.network = None
                self.ram_backup = False
                self.page = HOME
            return
        if cmd in WRITES:
            self.page = DONE
            self.checked = False
            self.snapshot = self.network = self.package = None
            self.ram_backup = False
        elif cmd == "check":
            self.page = VERSIONS
            self.choice = "keep"
        elif cmd in ("online", "offline"):
            # Never substitute a previously verified local build when the
            # selected release disappeared or is already installed.
            self.choice = "candidate" if changes.get("package") else "keep"
            self.page = REVIEW if changes.get("package") else VERSIONS
        elif cmd == "external":
            self.rows[2] = ("引导备份", "ok", "U 盘副本已验证")

    def automatic(self):
        """Only local checks. A RAM snapshot is never an installation credential."""
        rows = fresh_rows()
        m = {}
        changes = {}

        def step(n, name):
            rows[n] = (rows[n][0], "run", "检查中…")
            self.results.put((None, name, dict(rows=rows.copy(), model=m.copy())))

        def done(n, value):
            rows[n] = (rows[n][0], "ok", value)

        n = 0
        try:
            step(n, "正在识别平板与现有系统…")
            if self.live_inventory:
                original = first.fresh.inspect()
                if original:
                    charge = center.battery_percent()
                    if original.get("capacity_only"):
                        return "", dict(model=original, rows=first.checklist(original), checked=False,
                                        failure=True, charge=charge, package=None, network=None, snapshot=None)
                    if self.operator:
                        center.require(
                            first.fresh.armed() and original.get("unlocked"),
                            "需要专用首装环境，并确认引导器已解锁",
                        )
                        center.require(charge is not None and charge >= 50, "请充电至 50% 后再检查")
                    return "", dict(
                        model=original,
                        rows=first.checklist(original),
                        checked=True,
                        ip=wifi.status(),
                        charge=charge,
                        package=None,
                        choice="local",
                    )
            m = self.store.inspect()
            center.require(
                m["slot"] == "b" and m["boot_environment"] == "uboot-ram", "未确认 B 槽和内存启动环境"
            )
            changes.update(ip=wifi.status(), charge=center.battery_percent())
            if self.operator:
                center.require(
                    changes["charge"] is not None and changes["charge"] >= 30,
                    "无法确认电量达到 30%，请接上电源后重新检查",
                )
            done(n, system_line(m))
            n = 1
            step(n, "正在核对维护区…")
            center.require(m["ready"] or DEPLOY.is_dir(), "缺少配套的安装包，请使用首用镜像")
            if m["owned"]:
                doc = self.store._owner()
                if not m["ready"]:
                    center.require(
                        doc == center.provision_files(DEPLOY, self.store.public_key)[0],
                        "现有维护区与本次安装包不匹配，请使用原安装包",
                    )
                center.require(
                    center.digest(self.store.read(center.KIT, doc["size"])).hex() == doc["kit"]
                    and center.digest(self.store.read(center.FACTORY, center.BOOT)).hex()
                    == doc.get("base", center.SOURCE),
                    "机身恢复资料需要检查",
                )
                done(n, "机身维护和原引导备份已验证")
            elif DEPLOY.is_dir() and self.store.read(center.PROOF, center.BLOCK) != center.ZERO:
                doc = center.provision_files(DEPLOY, self.store.public_key)[0]
                center.require(
                    not m.get("occupied") and self.store._owner() == doc, "维护区域存在未知内容，已停止"
                )
                done(n, "有安装中断记录，继续前会逐页复核")
            else:
                self.store._empty()
                if DEPLOY.is_dir():
                    center.provision_files(DEPLOY, self.store.public_key)
                done(n, "已确认 512 MiB 空闲")
            n = 2
            if m.get("fresh_origin"):
                step(n, "正在核对本机首装备份…")
                try:
                    report = first.fresh.check_original(m, self.store.public_key)
                    center.require(report["verified"] and report["backup_source"] == "onboard",
                                   "原厂备份尚未验证")
                    done(2, "已核对本机原厂引导和分区表，不含个人文件")
                except first.fresh.tx.ExternalBackupRequired:
                    rows[2] = ("引导备份", "info", "未确认完整备份，需核对原安装 U 盘")
                done(3, "可从 Wi-Fi 或 U 盘检查兼容更新")
                return "", dict(changes, rows=rows, model=m, checked=True, package=None)
            step(n, "正在创建并回读内存备份…")
            if not self.ram_backup:
                self.store.backup(Path("/run") / ("Iceland-" + secrets.token_hex(6)))
                changes["ram_backup"] = True
            done(n, "内存副本已验证，重启后清除")
            n = 3
            step(n, "正在验证启动包…")
            if OFFLINE.is_dir():
                floor = max(m["active"], m["alternate"])
                local = up.verify(OFFLINE, current=0, public_key=self.store.public_key)
                if local["version"] > floor:
                    changes.update(package=local, network=None)
                    done(n, "plus" + str(local["version"]) + " 已验证")
                else:
                    done(n, "机身已有相同或更新的版本")
            else:
                done(n, "可从 Wi-Fi 或 U 盘获取")
        except Exception as exc:
            rows[n] = (rows[n][0], "bad", "未通过")
            for skipped in range(n + 1, len(rows)):
                rows[skipped] = (rows[skipped][0], "wait", "未执行")
            reason = str(exc) if isinstance(exc, (ValueError, up.UpdateError)) else type(exc).__name__
            changes.update(rows=rows, model=m, checked=False, package=None, network=None, failure=True)
            if n == 1 and ("已有" in reason or "未知" in reason or "proof" in reason):
                changes["space_blocked"] = True
                rows[n] = ("维护空间", "bad", "存在未知内容，已保护")
                # Report actual non-zero pages, never infer ownership from them.
                try:
                    counts = health.storage(self.store)
                    used = counts["nonzero_pages"] * counts["page_bytes"] / (1 << 20)
                    if used:
                        rows[n] = (
                            "维护空间",
                            "bad",
                            f"512 MiB 中约 {used:.1f} MiB 含有数据"
                            if used >= 0.1
                            else "检测到少量数据，已保护",
                        )
                except (ValueError, OSError):
                    pass
                return "维护区内有未确认的数据。安装已停止，原数据未改动。", changes
            return rows[n][0] + "检查未通过，" + reason[:100], changes
        changes.update(rows=rows, model=m, checked=True)
        return "", changes

    def work(self, cmd, ssid="", password="", freqs=()):
        if self.preview or (cmd in WRITES | {"external"} and not (self.writable() and self.checked)):
            raise ValueError("当前模式不允许该操作")
        if cmd == "probe":
            return self.automatic()
        if cmd in ("verify-stock", "verify-direct", "first"):
            return first.process(self, cmd)
        if self.model.get("fresh") and cmd not in ("join", "scan", "reboot"):
            raise ValueError("原厂设备不能执行维护操作")
        if cmd == "external":
            name = "Iceland-" + secrets.token_hex(6)
            with mounted(write=True) as (root, number):
                info = self.store.backup(root / name)
                center.require(info["current_backup"], "需要当前会话的独立备份")
            with mounted(expected=number) as (root, _):
                center.backup.verify_backup(root / name, info["manifest_sha256"])
            return "已在 U 盘回读验证 " + name + "。请保留备份。", dict(
                snapshot=(name, info["manifest_sha256"], number)
            )
        if cmd == "deploy":
            center.require(self.package is not None and self.checked, "先核验所选版本")
            up.verify(
                self.package["directory"],
                current=max(self.model["active"], self.model["alternate"]),
                public_key=self.store.public_key,
                expected_sha256=self.package["sha256"],
            )
            self.work("install")
            try:
                self.results.put((None, "入口已安装，正在准备一次试用…", {}))
                return self.work("stage")
            except Exception:
                raise ValueError("维护入口已装好，试用准备未完成，请重新检查。") from None
        if cmd in ("install", "uninstall"):
            center.require(self.snapshot and self.snapshot[2], "请先备份引导到 U 盘")
            name, sha, number = self.snapshot
            with mounted(expected=number) as (root, _):
                if cmd == "install":
                    m = self.store.install(DEPLOY, root / name, sha)
                else:
                    m = self.store.restore_loader(root / name, sha)
            center.require(m["ready"] == (cmd == "install"), "引导状态需要复查")
            return ("维护入口已安装并核验。" if m["ready"] else "已回读验证原版引导。"), dict(
                model=m, snapshot=None
            )
        if cmd in ("check", "online", "offline"):
            m = self.store.inspect()
            opts = dict(current=max(m["active"], m["alternate"]), public_key=self.store.public_key)
            if cmd == "online" or (cmd == "offline" and (not OFFLINE.is_dir() or m.get("fresh_origin"))):
                import shutil

                center.require(shutil.disk_usage("/run").free > 100 << 20, "内存空间不足，请重新启动维护环境")
            if cmd == "check":
                result = up.check(**opts)
            elif cmd == "offline":
                if OFFLINE.is_dir() and not m.get("fresh_origin"):
                    result = up.verify(OFFLINE, **opts)
                else:
                    with mounted() as (root, _):
                        result = up.stage("/run/iceland-updates", offline=root / "Iceland-Update", **opts)
            else:
                result = up.stage("/run/iceland-updates", expected_sha256=self.network["sha256"], **opts)
            status = result["status"]
            if status in ("unpublished", "current"):
                return (
                    "仓库尚未发布签名更新。"
                    if status == "unpublished"
                    else "机身已有该版本，没有更新的签名包。"
                ), dict(network=None, model=m)
            version = "plus" + str(result["version"])
            if status == "available":
                return "发现 " + version + "，更新清单签名有效。", dict(network=result, model=m)
            return version + " 的签名、镜像与启动结构已验证，尚未写入机身。", dict(
                package=result, model=m, network=None
            )
        if cmd == "stage":
            m = self.store.stage(self.package["directory"], expected_sha256=self.package["sha256"])
            return "已准备单次试启动。重启选 macOS，验证桌面后回到这里确认。", dict(
                model=m, package=None, network=None
            )
        if cmd in ("confirm", "cancel", "rollback", "factory"):
            m = self.store.finish(cmd)
            return "已回读，新默认版本为 " + version_label(m, m["active"]) + "。", dict(
                model=m, package=None, network=None
            )
        if cmd == "scan":
            networks, ip = wifi.scan(), wifi.status()
            return "已更新附近网络列表。", dict(networks=networks, ip=ip, offset=0,
                                              link_band=wifi.connected_band() if ip else "")
        if cmd == "join":
            ip = wifi.connect(ssid, password, wifi.WPA2, freqs=freqs)
            self.results.put((None, "已连接，正在自动校时…", {}))
            synced = self.checked and sync_network_clock()
            message = "已连接，时间已同步。" if synced else "已连接，自动校时未完成。可点上方时间手动校时。"
            return message, dict(ip=ip, page=WIFI, link_band=wifi.connected_band(), clock_synced=synced)
        if cmd == "reboot":
            identity = center.probe._identity()
            center.require(
                identity["boot_environment"] == "uboot-ram" and os.geteuid() == 0, "无法确认启动环境"
            )
            os.sync()
            subprocess.run(["/bin/busybox", "reboot", "-f"], check=True, timeout=10)
            return "正在重新启动…", {}
        raise ValueError("无法识别操作")


WRITES = {"first", "deploy", "install", "uninstall", "stage", "confirm", "cancel", "rollback", "factory"}
WARNINGS = {
    "first": (
        "确认清除数据并安装 macOS？",
        [
            "Android 文件、账户和应用将全部清除，无法撤销。",
            "用原厂 B 引导覆盖 boot_a，再将双启动写入 boot_b。",
            "保留 Android 系统，不切槽。中断可能需要电脑恢复。",
        ],
        "安装 macOS",
    ),
    "deploy": (
        "安装入口并准备试用？",
        [
            "将更新 B 槽前 1 MiB，并将选定版本写入备用区。",
            "保留 Android 和个人数据。安装中断可能需要电脑恢复。",
            "请保持供电，勿拔出 U 盘。",
        ],
        "安装并试用",
    ),
    "external": (
        "备份到独立 U 盘？",
        ["将在外接分区新建一个备份目录，约 106 MiB。", "备份含设备标识和启动资料，请妥善保存。"],
        "创建备份",
    ),
    "install": (
        "安装机身维护入口？",
        [
            "将写入专用维护区，替换 B 槽引导头的前 1 MiB。",
            "首次写入引导头时断电，可能需要电脑恢复。",
            "请保持电量充足，不要拔出 U 盘。",
        ],
        "确认安装",
    ),
    "uninstall": (
        "恢复原版启动菜单？",
        ["将还原 B 槽引导头，移除维护入口。", "保留维护区和两个系统的数据。切勿断电。"],
        "恢复引导",
    ),
    "stage": (
        "准备一次试启动？",
        ["写入备用启动区，下次启动 macOS 时试用一次。", "未确认保留时，再次启动会使用已确认版本。"],
        "写入备用区",
    ),
    "confirm": (
        "已在新版进入桌面？",
        ["仅在亲自验证新版桌面、输入和文件正常后确认。", "确认后每次启动都使用该版本。"],
        "已验证，设为默认",
    ),
    "cancel": ("取消本次试启动？", ["保留上次确认的版本。不会恢复或覆盖个人数据。"], "取消试启动"),
    "rollback": ("切回上一个启动包？", ["将交换两个启动包的默认顺序，仅影响后续启动。"], "切换默认"),
    "factory": (
        "恢复内置 plus32？",
        ["保留维护入口和用户数据，重置启动包选择。", "先前的试启动和版本选择将不再有效。"],
        "恢复默认",
    ),
    "reboot": (
        "重新启动平板？",
        [
            "将退出维护向导。临时备份、下载和网络连接会清除。",
            "按住下方按钮 2 秒再松开。点「取消」留在当前页面。",
        ],
        "重新启动",
    ),
}
BUSY = {
    "first": "正在复核安装来源、电量和引导状态…",
    "verify-direct": "正在检查安装条件…",
    "verify-stock": "正在读取安装盘…",
    "probe": "正在核对设备、引导和分区…",
    "scan": "正在扫描无线网络…",
    "join": "正在加入无线网络…",
    "check": "正在检查个人仓库的签名更新…",
    "online": "正在下载并验证启动包…",
    "offline": "正在验证本地启动包…",
    "external": "正在备份到 U 盘，请勿拔出…",
    "deploy": "正在复核更新和 U 盘备份，请勿断电…",
    "install": "正在复核 U 盘备份与维护区，请勿断电…",
    "stage": "正在验证并写入备用启动区，请勿断电…",
    "reboot": "正在重新启动…",
}


def previews(directory):
    directory.mkdir(parents=True, exist_ok=True)
    a = App(preview=True)

    def save(name):
        a.draw().save(directory / (name + ".png"))

    a.message = ""
    save("welcome")
    a.page = WIFI
    a.networks = [
        dict(ssid=name, security=wifi.WPA2, signal=-42 - n * 9)
        for n, name in enumerate(("Iceland", "Home Wi-Fi", "Studio"))
    ]
    save("wifi")
    a.ssid = "Iceland"
    save("keyboard")
    a.ssid = ""
    a.clock_input = "202612"
    save("clock")
    a.clock_input = None
    a.page = VERSIONS
    a.choice = "candidate"
    save("versions")
    a.page = REVIEW
    save("review")
    a.operator = True
    a.snapshot = ("preview", "", "preview")
    a.confirm = ("deploy", *WARNINGS["deploy"])
    save("hold")
    a.confirm = None
    a.operator = False
    a.snapshot = None
    a.page = DONE
    save("done")
    a.page = VERSIONS
    a.model.update(ready=True, owned=True, active=37, alternate=32)
    save("maintenance")
    a.model.update(trial=True, active=32, alternate=37, consumed=True)
    save("trial")
    a.model.update(trial=False, consumed=False)
    a.model.update(ready=False, owned=False, active=32, alternate=32)
    a.page = HOME
    a.checked = False
    a.busy = "正在创建并回读内存备份…"
    a.rows[2:] = [("引导备份", "run", "检查中…"), ("系统更新", "wait", "等待中")]
    save("checking")
    a.busy = None
    a.usb_state = "USB 诊断就绪"
    a.failure = True
    a.space_blocked = True
    a.rows[1:] = [
        ("维护空间", "bad", "512 MiB 中约 128.5 MiB 含有数据"),
        ("引导备份", "wait", "未执行"),
        ("系统更新", "wait", "未执行"),
    ]
    a.message = "维护区内有未确认的数据。安装已停止，原数据未改动。"
    save("blocked")
    a.confirm = ("reboot", *WARNINGS["reboot"])
    save("reboot")
    a = App(preview=True)
    a.model = dict(fresh=True, slot="b", unlocked=True, mirror=True, layout=a.model["layout"])
    a.rows = first.checklist(a.model)
    a.message = ""
    save("first-welcome")
    welcome = a.model
    a.checked = False
    for profile, old, android in (("unqualified", 488, 188), ("insufficient", 224, None)):
        a.model = dict(capacity_only=True, layout=dict(profile=profile, old_android_bytes=old << 30,
                       android_bytes=android << 30 if android else None, macos_bytes=center.MACOS_BYTES))
        a.rows = first.checklist(a.model)
        save("capacity-" + profile)
    a.model, a.checked = welcome, True
    a.rows = first.checklist(a.model)
    a.page = VERSIONS
    a.choice = "direct"
    save("first-account")
    a.choice = "local"
    save("first-source")
    a.page = REVIEW
    a.package = dict(code="123456ABCD", mirror=True)
    a.writable = lambda: True
    save("first-review")
    a.erasure = True
    a.confirm = ("first", *WARNINGS["first"])
    save("first-hold")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--preview", type=Path)
    args = p.parse_args()
    if args.preview:
        previews(args.preview)
        return
    from iceland_screen import Screen
    import iceland_diag

    center.require(
        os.geteuid() == 0 and Path("/opt/iceland/tablet.py").resolve() == Path(__file__).resolve(),
        "use the dedicated OPD2513 RAM image",
    )
    screen = Screen(width=W, height=H)
    try:
        app = App()
        app.start("probe")
        iceland_diag.start(app)
        next_frame = next_battery = controls_since = 0
        displayed_hits = ()
        while True:
            app.receive()
            if app.recheck.is_set():
                app.recheck.clear()
                if (
                    not app.busy
                    and not app.operator
                    and app.page == HOME
                    and not app.ssid
                    and not app.confirm
                    and app.clock_input is None
                ):
                    app.start("probe")
            if app.usb_state != app.displayed_usb_state:
                app.dirty = True
            if not app.busy and time.monotonic() >= next_battery:
                next_battery = time.monotonic() + 10
                charge = center.battery_percent()
                if charge != app.charge:
                    app.charge, app.dirty = charge, True
            if app.dirty or (app.busy and time.monotonic() >= next_frame):
                app.progress += 0.65
                screen.show(app.draw())
                if displayed_hits != tuple(app.hits):
                    displayed_hits = tuple(app.hits)
                    controls_since = time.monotonic()
                if app.needs_hold() and app.confirm_since is None:
                    app.confirm_since = time.monotonic()
                next_frame = time.monotonic() + 0.28
            tap = screen.poll(0.05 if app.needs_hold() else 0.10)
            if tap:
                # Discard contacts started on the previous screen or while busy.
                if screen.press_started < controls_since:
                    continue
                if app.needs_hold() and (
                    app.confirm_since is None or screen.press_started < app.confirm_since
                ):
                    continue
                app.tap(*tap, screen.held_seconds, screen.press_origin)
            elif app.needs_hold():
                app.press_animation(screen.contact())
    finally:
        screen.close()


if __name__ == "__main__":
    main()
