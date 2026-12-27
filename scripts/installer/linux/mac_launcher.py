#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build one local, read-only OPD2513 RAM launcher for Apple Silicon.

Run on the owner's Mac with Python, lz4, Xcode's command line tools and a
trusted copy of Android platform-tools. Put TMPDIR and OUTPUT in a private
directory outside source control and cloud sync. Use the separately recorded
manifest hash and the SHA-256 of the trusted local fastboot executable.

python3 -B mac_launcher.py RAM_DIR OUTPUT --manifest-sha256 DIGEST \
    --fastboot PATH --fastboot-sha256 TOOL_DIGEST

Check the output digest before opening the executable. Ad hoc signing and
internal hashes do not establish provenance. Never redistribute this file.
Double click for a confirmation dialog or run OUTPUT --check without USB.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tempfile

if __package__:
    from . import start
else:
    import start

SOURCE = Path(__file__).resolve().with_suffix(".m")
HOST = "fastboot"
SECTIONS = {start.LOADER: "__loader", start.KIT: "__kit", HOST: "__tool"}


def validate(files, report, digest):
    start.require(isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest),
                  "需要独立记录的清单 SHA-256")
    start.require(
        report.get("manifest_sha256") == digest and report.get("digest_pinned") is True
        and report.get("device") == "OPD2513" and report.get("status") == "offline-verified"
        and report.get("first_install") is False and "volume_offline" not in report
        and set(files) == {start.LOADER, start.KIT}
        and report.get("images") == {k: start.sha(v) for k, v in files.items()},
        "只接受校验通过的 OPD2513 只读启动包，不能首装或启动统一盘演练包",
    )


def system_binary(path):
    """Neither the embedded tool nor the launcher may need third-party dylibs."""
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", path], check=True)
    info = subprocess.check_output(["/usr/bin/otool", "-arch", "arm64", "-hv", path], text=True)
    start.require(re.search(r"MH_MAGIC_64\s+ARM64\s+ALL\s+\S+\s+EXECUTE\b", info),
                  "需要 Apple Silicon 可执行文件")
    deps = subprocess.check_output(["/usr/bin/otool", "-arch", "arm64", "-L", path], text=True)
    libs = deps.splitlines()[1:]
    start.require(libs and all(line.strip().startswith(("/usr/lib/", "/System/Library/Frameworks/"))
                               for line in libs), "包含非系统依赖")


def compile_launcher(work, report, files):
    # Seal exactly the bytes already inspected, never reopen the input paths.
    binary = work / "Iceland"
    cc = ["/usr/bin/clang", "-arch", "arm64", "-mmacosx-version-min=12.0",
          "-Wall", "-Wextra", "-Werror", "-fobjc-arc", "-O2", "-framework", "AppKit",
          "-I", work, SOURCE, "-o", binary, "-Wl,-segprot,__ICELAND,r--,r--"]
    native = [[key, value] for key, value in start.NATIVE.items()]
    header = [f'#define MANIFEST_SHA @"{report["manifest_sha256"]}"',
              f'#define LOADER_VERSION @{json.dumps(report["loader_version"])}',
              f'#define RAM_MARKER @{json.dumps(start.MARKER)}',
              "#define NATIVE_VARS @[" + ", ".join(
                  f"@[@{json.dumps(k)}, @{json.dumps(v)}]" for k, v in native) + "]"]
    payloads = []
    for name, section in SECTIONS.items():
        path = work / name
        path.write_bytes(files[name])
        if name == HOST:
            path.chmod(0o500)
            system_binary(path)
        for arg in ("-sectcreate", "__ICELAND", section, path):
            cc.extend(["-Xlinker", arg])
        payloads.append(f'{{@"{name}", "{section}", {len(files[name])}, @"{start.sha(files[name])}"}}')
    header.append("#define PAYLOADS {" + ", ".join(payloads) + "}")
    (work / "config.h").write_text("\n".join(header) + "\n", encoding="utf-8")
    subprocess.run(cc, check=True, env=dict(os.environ, TMPDIR=str(work), CLANG_MODULE_CACHE_PATH=str(work)))
    binary.chmod(0o700)
    system_binary(binary)
    subprocess.run([binary, "--check"], check=True, timeout=30, stdin=subprocess.DEVNULL)
    return binary


def build(directory, digest, fastboot, tool_digest, output):
    start.require(platform.system() == "Darwin" and platform.machine() == "arm64", "需要 Apple Silicon Mac")
    root = output.parent.resolve(strict=True)
    info = root.stat()
    start.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
                  and not any((p / ".git").exists() for p in (root, *root.parents)),
                  "请在源码仓库以外使用本人的私有目录，权限为 700")
    start.require(not os.path.lexists(output), "目标文件已存在")
    start.require(isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest),
                  "需要独立记录的清单 SHA-256")
    tool = start._read(fastboot.resolve(strict=True), 64 << 20)
    start.require(start.sha(tool) == tool_digest, "本机 fastboot 摘要不一致")
    files, report = start.check(directory, digest, first_install=False)
    validate(files, report, digest)
    with tempfile.TemporaryDirectory(prefix=".iceland-", dir=root) as tmp:
        binary = compile_launcher(Path(tmp), report, {**files, HOST: tool})
        result = start.sha(binary.read_bytes())
        os.link(binary, root / output.name)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--fastboot", required=True, type=Path)
    parser.add_argument("--fastboot-sha256", required=True)
    args = parser.parse_args()
    try:
        print("SHA-256", build(args.directory, args.manifest_sha256, args.fastboot,
                               args.fastboot_sha256, args.output))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"未生成启动助手。{error}\n")


if __name__ == "__main__":
    main()
