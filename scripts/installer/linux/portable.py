#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a single local Python application containing the two verified RAM stages.

The builder fully inspects the boot images and their embedded Linux environment.
The operator must authenticate the finished application's digest BEFORE opening
it. Embedded hashes detect accidental corruption and are not a trust anchor.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

if __package__:
    from . import start
else:
    import start


def inspect_app(path):
    with zipfile.ZipFile(path) as z:
        start.require(sorted(z.namelist()) == sorted(("__main__.py", "start.py", "bundle.json",
                                                       start.LOADER, start.KIT)), "启动助手内容不完整")
        start.require(z.getinfo("bundle.json").file_size < 4096, "启动清单异常")
        record = json.loads(z.read("bundle.json"), object_pairs_hook=start._unique)
    start.require(record["device"] == "OPD2513" and record["first_install"] is True
                  and record["digest_pinned"] is True
                  and set(record["images"]) == {start.LOADER, start.KIT}, "启动助手型号或模式不符")
    return record


def launch(path, expected, *, check_only=False):
    record = inspect_app(path)
    start.require(record == expected, "启动助手版本不一致")
    offline = record.get("volume_offline", False)
    with tempfile.TemporaryDirectory(prefix="iceland-") as temp:
        paths = {}
        with zipfile.ZipFile(path) as z:
            for name in (start.LOADER, start.KIT):
                obj = z.getinfo(name)
                start.require(obj.compress_type == zipfile.ZIP_STORED and 0 < obj.file_size <= start.LIMITS[name],
                              "启动文件长度错误")
                data = z.read(obj)
                start.require(start.sha(data) == record["images"][name], "启动文件已损坏")
                if not check_only and not offline:
                    paths[name] = Path(temp).resolve() / name
                    with paths[name].open("xb") as f:
                        f.write(data)
                    paths[name].chmod(0o400)
        print("一加平板 3 Pro  ·  两段内存启动文件校验通过")
        if offline:
            print("统一系统盘开发版仅供离线演练。此助手只校验文件，不连接或写入平板。")
            print("含本地固件，仅供设备所有者自用，请勿上传或分发。")
            return
        print("已包含联网组装工具" if record["online_tools"] else "开发测试版，缺少联网组装工具，不能直接联网安装")
        if record["online_tools"] and not record.get("local_parts"):
            print("开发测试版，缺少本机专用组件，联网首装已停用")
        print("含本地固件，仅供设备所有者自用，请勿上传或分发。")
        if check_only:
            return
        print("请先备份个人文件。仅接入一台已解锁的 OPD2513，停在原厂 Fastboot。")
        print("电脑只临时启动向导。首次安装会清除 Android 用户数据，需在平板上另外确认。")
        if input("现在临时启动吗？输入 Y 继续，其他输入取消  ").strip().lower() != "y":
            print("已取消")
            return
        print("正在检查引导状态并临时启动。请保持 USB 连接。", flush=True)
        start._send(paths, record)
        print("两段传输已获确认。请等待平板显示「你好」，然后在平板上继续。")


def build(directory, digest, output):
    start.require(digest and len(digest) == 64, "需要独立记录的清单摘要")
    files, report = start.check(directory, digest, first_install=True)
    embedded = start._members(start._inflate(start._segments(files[start.KIT])[1]))
    report["online_tools"] = start.ONLINE in embedded
    report["local_parts"] = "opt/iceland-private/first/KernelCache" in embedded
    code = Path(__file__).read_text()
    code = code.replace("\nSEALED = None\n", "\nSEALED = " + repr(report) + "\n")
    start.require("\nSEALED = {" in code, "助手未封装")
    with output.open("xb") as target:
        target.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as z:
            z.writestr("__main__.py", code)
            z.writestr("start.py", Path(start.__file__).read_bytes())
            z.writestr("bundle.json", json.dumps(report, sort_keys=True))
            for name in (start.LOADER, start.KIT):
                z.writestr(name, files[name])
    launch(output, report, check_only=True)
    output.chmod(0o700)
    print("SHA-256", start.sha(output.read_bytes()))


SEALED = None


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    if SEALED is None:
        parser.add_argument("directory", type=Path)
        parser.add_argument("output", type=Path)
        parser.add_argument("--manifest-sha256", required=True)
        args = parser.parse_args()
        build(args.directory, args.manifest_sha256, args.output)
    else:
        parser.add_argument("--check", action="store_true", help="仅校验，不连接平板")
        args = parser.parse_args()
        try:
            launch(Path(sys.argv[0]), SEALED, check_only=args.check)
        except (EOFError, KeyboardInterrupt):
            parser.exit(1, "已停止。请检查平板当前状态。\n")
        except (ValueError, KeyError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
            parser.exit(1, f"未完成，请检查启动助手、fastboot 和 USB 连接。{error}\n")


if __name__ == "__main__":
    main()
