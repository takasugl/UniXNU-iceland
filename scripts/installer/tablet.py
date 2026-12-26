#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Iceland 0.2. Standalone landscape touch UI. --preview never accesses hardware."""

import argparse
from functools import lru_cache
import math
import os
from pathlib import Path
import queue
import secrets
import subprocess
import threading

from PIL import Image, ImageDraw, ImageFont
import iceland_center as center
import iceland_update as up
import iceland_wifi as wifi
from iceland_usb import mounted

W, H = 1696, 1200
PAGES = ["设备总览", "接管与备份", "系统更新", "恢复与回退", "无线网络"]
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


@lru_cache(maxsize=54)
def font(size):
    if Path(FONT).is_file():
        return ImageFont.truetype(FONT, size, index=2)
    for p in ("/System/Library/Fonts/STHeiti Medium.ttc", "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc"):
        if Path(p).is_file():
            return ImageFont.truetype(p, size)
    raise RuntimeError("missing Chinese UI font")


@lru_cache(maxsize=1)
def landscape():
    """Original vector landscape. Render once, never allocate at scanout size."""
    w, h = 1136, 308
    img = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(img)
    for x in range(w):
        t = x / w
        d.line((x, 0, x, h), fill=(int(28 + 56 * t), int(52 + 115 * t), int(118 + 125 * t)))
    d.ellipse((889, 42, 999, 152), "#e2f2ff")
    for color, points in [
        ("#99caef", [(450, 308), (724, 118), (819, 195), (1021, 83), (1136, 132)]),
        ("#659fee", [(465, 308), (658, 194), (719, 218), (860, 87), (937, 163), (1003, 145), (1136, 236)]),
        ("#4076d8", [(412, 308), (639, 169), (720, 242), (801, 212), (894, 255), (1091, 116), (1136, 159)]),
        ("#2856b2", [(400, 308), (683, 231), (779, 265), (910, 208), (990, 260), (1136, 195)]),
        ("#163786", [(585, 308), (876, 263), (955, 291), (1136, 240)]),
    ]:
        d.polygon(points + [(w, h)], fill=color)
    d.polygon(
        [(793, 149), (860, 87), (918, 144), (876, 122), (857, 140), (847, 126), (825, 143), (827, 128)],
        "#e9f8ff",
    )
    mask = Image.new("L", img.size)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, w - 1, h - 1), 34, fill=255)
    return img, mask


class App:
    def __init__(self, preview=False):
        self.preview = preview
        marker = Path("/etc/iceland/operator-enabled")
        self.operator = not preview and marker.is_file() and marker.read_text().strip() == "v0.2"
        self.store = None if preview else center.Store(armed=self.operator)
        self.page = 0
        self.message = "确认无误后，再选择下一步。"
        self.busy = self.confirm = self.network = self.snapshot = self.package = None
        self.model = {}
        self.ssid = ""
        self.ip = ""
        self.secret = ""
        self.networks = []
        self.offset = 0
        self.shift = False
        self.hits = []
        self.results = queue.Queue()
        self.dirty = True
        self.failure = False
        self.progress = 0
        self.ram_backup = False
        self.charge = None
        if preview:
            self.model = dict(
                active=32,
                slot="b",
                boot_environment="uboot-ram",
                layout={"android_bytes": 169398517760},
                installed_version="plus32-gmem",
                trial=False,
                ready=False,
            )
            self.message = "离线界面演示。未连接设备。"
            self.charge = 82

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

    def icon(self, i, x, y, color):
        def line(points):
            self.d.line([(x + a, y + b) for a, b in points], color, 4, joint="curve")

        def box(a, b, c, d):
            return x + a, y + b, x + c, y + d

        if i == 0:
            self.d.rounded_rectangle(box(-18, -13, 18, 13), 5, outline=color, width=3)
            line([(-7, 8), (7, 8)])
        if i == 1:
            self.d.rounded_rectangle(box(-16, -8, 16, 16), 4, outline=color, width=3)
            line([(-12, -14), (12, -14)])
            line([(-7, 1), (7, 1)])
        if i == 2:
            line([(0, -16), (0, 8)])
            line([(-10, -2), (0, 8), (10, -2)])
            line([(-16, 8), (-16, 16), (16, 16), (16, 8)])
        if i == 3:
            self.d.arc(box(-15, -15, 15, 15), 172, 475, fill=color, width=4)
            line([(-17, -10), (-16, 1), (-5, 0)])
            line([(0, -9), (0, 0), (7, 4)])
        if i == 4:
            for r in (14, 23, 32):
                self.d.arc(box(-r, 17 - r, r, 17 + r), 226, 314, fill=color, width=4)
            self.d.ellipse(box(-3, 10, 3, 16), color)

    def chrome(self):
        self.d.rectangle((0, 0, 419, H), fill="#e8eef8")
        self.rect((48, 57, 130, 139), ACCENT, 22)
        self.d.polygon([(58, 118), (87, 77), (104, 98), (111, 92), (122, 118)], WHITE)
        self.d.polygon([(77, 118), (91, 100), (107, 118)], "#9dc6ff")
        self.text(153, 82, "Iceland", 41, bold=True)
        self.text(155, 124, "维护中心   v0.2", 24, MUTED)
        for i, p in enumerate(PAGES):
            y = 202 + 94 * i
            if i == self.page:
                self.rect((30, y, 389, y + 80), WHITE, 21)
            c = ACCENT if i == self.page else "#485d77"
            self.icon(i, 80, y + 40, c)
            self.text(132, y + 40, p, 30, c, bold=i == self.page)
            self.hits.append(((30, y, 389, y + 80), "page" + str(i)))
        if self.model:
            power = "电量待识别" if self.charge is None else "电池   " + str(self.charge) + "%"
            self.text(
                59, 872, power, 25, MUTED if self.charge is not None and self.charge >= 30 else ORANGE
            )
        self.d.line((52, 932, 363, 932), "#d3deed", 2)
        self.icon(4, 73, 994, OK if self.ip else MUTED)
        self.text(113, 993, self.ip or "未连接 Wi-Fi", 25, OK if self.ip else MUTED, limit=270)
        self.button((43, 1060, 375, 1138), "重新启动", "reboot")
        self.text(488, 95, PAGES[self.page], 49, bold=True)
        self.rect((1332, 62, 1622, 132), "#e3f3ec" if self.operator else "#e4edff", 35)
        self.d.ellipse((1366, 90, 1380, 104), OK if self.operator else ACCENT)
        self.text(
            1400,
            97,
            "离线演示" if self.preview else ("需手动确认" if self.operator else "只读测试模式"),
            25,
            OK if self.operator else ACCENT,
        )
        if self.busy:
            self.d.line((490, 1048, 1622, 1048), SEP, 7)
            x = 490 + int(880 * (0.5 + 0.5 * math.sin(self.progress)))
            self.d.line((x, 1048, x + 250, 1048), ACCENT, 7)
        self.text(
            490,
            1100,
            self.busy or self.message,
            25,
            ACCENT if self.busy else ORANGE if self.failure else MUTED,
            limit=1120,
        )

    def row(self, y, title, detail, action=None, key=None, enabled=True, accent=False):
        self.rect((486, y, 1622, y + 144))
        self.text(526, y + 48, title, 31, bold=True, limit=787 if key else 1040)
        self.text(526, y + 100, detail, 24, MUTED, limit=790 if key else 1050)
        if key:
            self.button((1340, y + 34, 1580, y + 110), action, key, accent, enabled)

    def overview(self):
        m = self.model
        art, mask = landscape()
        self.canvas.paste(art, (486, 177), mask)
        self.text(538, 244, "ONEPLUS     /     OPD2513", 24, "#bbd8ff")
        self.text(534, 322, "OnePlus Pad 3 Pro", 51, WHITE, bold=True)
        line = (
            ("macOS 27.3    ·    plus" + str(m["active"]) + "    /    Android") if m else "等待核验当前安装"
        )
        self.text(538, 416, line, 26, "#dcecff")
        for i, (label, value) in enumerate(
            [
                ("macOS 分区", "300 GiB"),
                ("Data 数据卷", "283 GiB"),
                (
                    "Android 用户空间",
                    ("%.2f GiB" % (m["layout"]["android_bytes"] / (1 << 30))) if m else "",
                ),
            ]
        ):
            x = 486 + i * 384
            self.rect((x, 513, x + 368, 691))
            self.text(x + 35, 564, label, 25, MUTED)
            self.text(x + 33, 634, value if m else "—", 39, bold=True)
        slot = (m.get("slot") or "").upper()
        env = (
            "U-Boot   ·   "
            + (slot + " 槽" if slot else "槽位未确认")
            + "   ·   "
            + ("机身维护已安装" if m.get("ready") else "临时维护环境")
        )
        self.row(718, "启动环境", env if m else "正在等待检查结果", "重新检测", "probe")
        self.row(
            880,
            "系统更新" if m.get("ready") else "保留双系统",
            "内核和驱动作为完整启动包更新。" if m.get("ready") else "先备份现有引导，再检查是否可以接管。",
            "查看更新" if m.get("ready") else "查看接管",
            "page2" if m.get("ready") else "page1",
            True,
            True,
        )

    def pages(self):
        m = self.model
        active = m.get("active", 32)
        other = m.get("alternate", 32)
        can = bool(
            m
            and self.operator
            and not m.get("occupied")
            and m.get("slot") == "b"
            and m.get("boot_environment") == "uboot-ram"
        )
        ready = can and m["ready"]
        trial = m.get("trial", False)
        y = [195, 363, 531, 699, 867]
        if self.page == 0:
            self.overview()
        elif self.page == 1:
            self.row(
                y[0],
                "固定布局检查",
                "已核对 B 槽、300 GiB 分区和 283 GiB Data 元数据。"
                if m.get("slot") == "b"
                else "只支持已安装的 300 GiB 分区和有效的 283 GiB Data。",
                "重新检测",
                "probe",
            )
            self.row(
                y[1],
                "引导备份",
                "保存 boot_b 和分区校验资料，不包含个人文件。",
                "已备份到内存" if self.ram_backup else "备份到内存",
                "backup",
                bool(m) and not self.ram_backup,
            )
            self.row(
                y[2],
                "外接 U 盘备份",
                "需要一个独立分区和至少 120 MiB 可用空间。",
                "备份到 U 盘",
                "external",
                can,
                True,
            )
            self.row(
                y[3],
                "维护区域检查",
                "检查 Data 以外末尾 512 MiB 是否全部为空，发现内容就停止。",
                "检查空间",
                "space",
                bool(m),
            )
            valid = bool(self.snapshot and self.snapshot[2])
            self.row(
                y[4],
                "安装机身入口" if not m.get("ready") else "机身入口已安装",
                "保留原 macOS 和 Android，新增维护中心。需首用包与本次外接备份。",
                "安装入口",
                "install",
                bool(can and valid and not m["ready"] and DEPLOY.is_dir()),
                True,
            )
        elif self.page == 2:
            self.row(
                y[0],
                "来自个人仓库的更新",
                "takasugl / UniXNU-iceland   ·   Ed25519 签名",
                "检查更新",
                "check",
                bool(m),
                True,
            )
            self.row(
                y[1],
                "下载并验证",
                "只接收签名、机型、版本和完整性都匹配的启动包。",
                "下载到内存",
                "online",
                bool(self.network),
            )
            self.row(
                y[2],
                "离线启动包",
                "使用本次引导附带的本地签名版本，无需联网。"
                if OFFLINE.is_dir()
                else "从 U 盘根目录的 Iceland-Update 文件夹加载签名包。",
                "验证本地包" if OFFLINE.is_dir() else "从 U 盘读取",
                "offline",
                bool(m),
            )
            self.row(
                y[3],
                "试启动 plus" + str(self.package["version"]) if self.package else "试启动新版",
                "写入备用区。新版本只启动一次，确认前下次仍回原版。",
                "准备试启动",
                "stage",
                bool(ready and not trial and self.package),
                True,
            )
            self.row(
                y[4],
                "试启动 plus" + str(other) if trial else "试启动结果",
                "请核对新版能进入桌面，失败时在“恢复与回退”中取消。"
                if trial
                else "请先验证新版能进桌面，再回维护中心确认保留。",
                "确认已进桌面",
                "confirm",
                bool(ready and m.get("consumed")),
            )
        elif self.page == 3:
            self.row(
                y[0],
                "当前默认系统",
                ("macOS  ·  plus" + str(active)) if m else "未检测到可用系统",
                "检测状态",
                "probe",
            )
            self.row(
                y[1],
                "待确认版本" + ("   plus" + str(other) if trial else ""),
                "取消试启动，继续使用已确认版本。",
                "取消试启动",
                "cancel",
                ready and trial,
            )
            self.row(
                y[2],
                "上一个启动包",
                "只切换启动镜像，保留 Data。",
                "切回上一版",
                "rollback",
                ready and not trial and other != active,
            )
            self.row(
                y[3],
                "内置 plus32",
                "从原来的 boot_b 启动 macOS，保留维护入口。",
                "恢复默认",
                "factory",
                ready,
            )
            self.row(
                y[4],
                "移除维护入口",
                "恢复原版菜单。保留维护区备份，不擦除磁盘。",
                "恢复引导",
                "uninstall",
                bool(ready and self.snapshot and self.snapshot[2]),
            )
        else:
            self.row(
                y[0],
                "无线网络",
                self.ip or "支持 WPA2 个人版，凭据只用于本次启动。",
                "重新扫描",
                "scan",
                True,
                True,
            )
            for i, n in enumerate(self.networks[self.offset : self.offset + 3]):
                self.row(
                    y[i + 1],
                    n["ssid"],
                    n["security"] + "   ·   " + str(n["signal"]) + " dBm",
                    "连接" if n["security"] == wifi.WPA2 else "不支持",
                    "net" + str(i + self.offset),
                    n["security"] == wifi.WPA2,
                )
            if not self.networks:
                self.text(525, 472, "点击“重新扫描”查找附近的网络。", 27, MUTED)
            self.button((486, 885, 722, 961), "上一页", "prev", False, self.offset > 0)
            self.button(
                (1385, 885, 1621, 961), "下一页", "next", False, self.offset + 3 < len(self.networks)
            )

    def keyboard(self):
        self.rect((458, 157, 1654, 1035))
        self.text(518, 229, self.ssid, 34, bold=True, limit=1030)
        self.rect((514, 283, 1590, 378), "#f3f6fb", 16)
        self.text(538, 331, "•" * len(self.secret) if self.secret else "Wi-Fi 密码", 27, MUTED, limit=1000)
        lines = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm,./", "-=[]\\;'\x60"]
        if self.shift:
            lines = ["!@#$%^&*()", "QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM<>?", '_+{}|:"~']
        for r, chars in enumerate(lines):
            start = 1054 - len(chars) * 53
            for n, ch in enumerate(chars):
                x, y = start + n * 106, 412 + r * 92
                self.button((x, y, x + 96, y + 78), ch, "type" + ch)
        for n, (name, cmd) in enumerate(
            [
                ("取消", "dismiss"),
                ("小写" if self.shift else "大写 / 符号", "shift"),
                ("空格", "type "),
                ("删除", "delete"),
                ("加入", "join"),
            ]
        ):
            x = 503 + n * 219
            self.button((x, 906, x + 205, 990), name, cmd, n == 4, n != 4 or len(self.secret) >= 8)

    def draw(self):
        self.canvas = Image.new("RGB", (W, H), "#f4f7fc")
        self.d = ImageDraw.Draw(self.canvas)
        self.hits = []
        self.chrome()
        if self.ssid:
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
            self.button((847, 697, 1301, 779), self.confirm[3], "accept", True, True, True)
        if self.busy:
            self.hits = []
        self.dirty = False
        return self.canvas

    def tap(self, x, y):
        if self.busy or self.dirty:
            return
        for (left, top, right, bottom), cmd in reversed(self.hits):
            if left <= x <= right and top <= y <= bottom:
                self.action(cmd)
                return

    def action(self, cmd):
        if self.busy or cmd not in {key for box, key in self.hits}:
            return
        self.dirty = True
        self.failure = False
        if cmd == "dismiss":
            self.ssid = self.secret = ""
            self.confirm = None
        elif cmd.startswith("page"):
            self.page = int(cmd[-1])
        elif cmd in ("next", "prev"):
            self.offset += 3 if cmd == "next" else -3
        elif cmd.startswith("net"):
            self.ssid = self.networks[int(cmd[3:])]["ssid"]
            self.secret = ""
            self.shift = False
        elif cmd == "shift":
            self.shift = not self.shift
        elif cmd.startswith("type"):
            self.secret = (self.secret + cmd[4:])[:64]
        elif cmd == "delete":
            self.secret = self.secret[:-1]
        elif cmd in WARNINGS:
            self.confirm = (cmd, *WARNINGS[cmd])
        else:
            if cmd == "accept":
                cmd = self.confirm[0]
                self.confirm = None
            self.start(cmd)

    def start(self, cmd):
        if self.busy:
            return
        ssid, password = self.ssid, self.secret
        self.ssid = self.secret = ""
        self.dirty = True
        if self.preview:
            self.message = "仅演示操作流程，未连接网络或设备。"
            return
        self.busy = BUSY.get(cmd, "正在处理，请勿断电或移除设备…")
        if cmd == "check":
            self.network = None
        if cmd == "join":
            self.ip = ""
        if cmd in ("online", "offline"):
            self.package = None
        if cmd == "external":
            self.snapshot = None
        if cmd == "probe" or cmd in WRITES:
            self.model = {}
        threading.Thread(target=self.execute, args=(cmd, ssid, password), daemon=True).start()

    def execute(self, cmd, ssid, password):
        try:
            message, changes = self.work(cmd, ssid, password)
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

    def receive(self):
        try:
            self.failure, self.message, changes = self.results.get_nowait()
        except queue.Empty:
            return
        self.__dict__.update(changes)
        self.busy = None
        self.dirty = True

    def work(self, cmd, ssid="", password=""):
        if self.preview or (cmd in WRITES | {"external"} and not self.operator):
            raise ValueError("当前模式不允许该操作")
        if cmd == "probe":
            m = self.store.inspect()
            msg = "已核对启动包、分区和数据卷元数据。"
            if m.get("occupied"):
                msg = "维护区域存在未知内容，仅允许查看和备份。"
            elif m.get("slot") != "b" or m["boot_environment"] != "uboot-ram":
                msg = "启动来源或 B 槽未确认，已锁定机身写入。"
            elif m.get("trial"):
                msg = "有待确认的试启动。请查看“系统更新”或“恢复与回退”。"
            return msg, dict(model=m, ip=wifi.status(), charge=center.battery_percent())
        if cmd == "space":
            m = self.store.inspect()
            if m["owned"]:
                return "已识别机身维护区，不会重新分配空间。", dict(model=m)
            self.store._empty()
            msg = "维护区域 512 MiB 已逐字节确认全零。"
            if DEPLOY.is_dir():
                center.provision_files(DEPLOY, self.store.public_key)
                msg += " 安装包签名和配对文件校验通过。"
            return msg, dict(model=m)
        if cmd in ("backup", "external"):
            if cmd == "backup" and self.ram_backup:
                raise ValueError("已有内存备份，本次无需重复备份。")
            name = "Iceland-" + secrets.token_hex(6)
            if cmd == "backup":
                self.store.backup(Path("/run") / name)
                return "内存副本已回读通过，重启即丢弃。安装前仍须备份到 U 盘。", dict(ram_backup=True)
            with mounted(write=True) as (root, number):
                info = self.store.backup(root / name)
                center.require(info["current_backup"], "需要当前会话的独立备份")
            with mounted(expected=number) as (root, _):
                center.backup.verify_backup(root / name, info["manifest_sha256"])
            return "已在 U 盘回读验证 " + name + "。请保留备份。", dict(
                snapshot=(name, info["manifest_sha256"], number)
            )
        if cmd in ("install", "uninstall"):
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
            if cmd == "online" or (cmd == "offline" and not OFFLINE.is_dir()):
                import shutil

                center.require(
                    shutil.disk_usage("/run").free > 100 << 20, "内存空间不足，请重新启动维护环境"
                )
            if cmd == "check":
                result = up.check(**opts)
            elif cmd == "offline":
                if OFFLINE.is_dir():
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
            return version + " 的签名、镜像与启动结构已验证，尚未写入机身。", dict(package=result, model=m)
        if cmd == "stage":
            m = self.store.stage(self.package["directory"])
            return "已准备单次试启动。重启选 macOS，验证桌面后回到这里确认。", dict(
                model=m, package=None, network=None
            )
        if cmd in ("confirm", "cancel", "rollback", "factory"):
            m = self.store.finish(cmd)
            return "已回读，新默认版本为 plus" + str(m["active"]) + "。", dict(
                model=m, package=None, network=None
            )
        if cmd == "scan":
            return "已更新附近网络列表。", dict(networks=wifi.scan(), ip=wifi.status(), offset=0)
        if cmd == "join":
            return "无线网络已连接，仅本次启动有效。", dict(ip=wifi.connect(ssid, password, wifi.WPA2))
        if cmd == "reboot":
            identity = center.probe._identity()
            center.require(
                identity["boot_environment"] == "uboot-ram" and os.geteuid() == 0, "无法确认启动环境"
            )
            os.sync()
            subprocess.run(["/bin/busybox", "reboot", "-f"], check=True, timeout=10)
            return "正在重新启动…", {}
        raise ValueError("无法识别操作")


WRITES = {"install", "uninstall", "stage", "confirm", "cancel", "rollback", "factory"}
WARNINGS = {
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
            "结束本次维护。仅在内存中的备份、下载和网络连接将丢失。",
            "请先确认需要保留的备份已存放在外接设备上。",
        ],
        "重新启动",
    ),
}
BUSY = {
    "probe": "正在核对设备、引导和分区…",
    "scan": "正在扫描无线网络…",
    "join": "正在加入无线网络…",
    "check": "正在检查个人仓库的签名更新…",
    "online": "正在下载并验证启动包…",
    "offline": "正在验证本地启动包…",
    "space": "正在核对维护区和安装包…",
    "backup": "正在回读内存备份…",
}


def previews(directory):
    directory.mkdir(parents=True, exist_ok=True)
    a = App(preview=True)

    def save(name):
        a.draw().save(directory / (name + ".png"))

    for i in range(5):
        a.page = i
        if i == 4:
            a.networks = [dict(ssid="Iceland", security=wifi.WPA2, signal=-42)]
        save("page" + str(i))
    a.ssid = "Iceland"
    save("keyboard")
    a.ssid = ""
    a.page = 1
    a.confirm = ("install", *WARNINGS["install"])
    save("confirmation")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--preview", type=Path)
    args = p.parse_args()
    if args.preview:
        previews(args.preview)
        return
    from iceland_screen import Screen
    import time

    center.require(
        os.geteuid() == 0 and Path("/opt/iceland/tablet.py").resolve() == Path(__file__).resolve(),
        "use the dedicated OPD2513 RAM image",
    )
    screen = Screen(width=W, height=H)
    try:
        app = App()
        app.start("probe")
        next_frame = 0
        while True:
            app.receive()
            if app.dirty or (app.busy and time.monotonic() >= next_frame):
                app.progress += 0.65
                screen.show(app.draw())
                next_frame = time.monotonic() + 0.28
            tap = screen.poll(0.10)
            if tap:
                app.tap(*tap)
    finally:
        screen.close()


if __name__ == "__main__":
    main()
