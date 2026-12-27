#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check OPD2513 RAM images offline, or explicitly boot them via Fastboot.

python3 -B start.py DIR --manifest-sha256 TRUSTED_DIGEST --boot [--first-install]

Use the digest recorded separately by the builder. Requires lz4 and, only for
--boot, Android platform-tools. No automatic retries or persistent Fastboot
operations. A transfer acknowledgement does not prove Linux reached the UI.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import struct
import subprocess as sp
import tempfile
import time
import zlib
from pathlib import Path, PurePosixPath

PAGE = 4096
LIMIT = (1 << 30) - PAGE
MARKER = "OPD2513_RAM_MAINT02_ABL"
LOADER = "boot-uboot.img"
KIT = "linux-efi-kit.img"
RAMDISK = "initramfs.cpio.lz4"
LEGACY = "boot-uboot-ram08.img"
LIMITS = {LOADER: 1 << 20, KIT: LIMIT, RAMDISK: LIMIT, LEGACY: 1 << 20}
FIRST = "etc/iceland/first-install"
ONLINE = "etc/iceland/online-tools"
VOLUME = "etc/iceland/volume-tools"
VOLUME_MODE = b"OPD2513-volume-offline-v1"
VOLUME_MODULES = ("store", "volume", "volume_mount", "volume_files", "volume_update", "volume_prepare",
                  "volume_map", "volume_cache")
# This verifier also runs in a standalone zip application without the checkout.
# Keep these independent pins in sync with iceland_volume.sources and TOOLS.
VOLUME_NOTICES = {
    "image/packed_ramdisk.py.license": "b59cb0b32336a7c301455e0c850b1383d5a34f98530d2fee80261b832d2ad953",
    "image/apfs-tools/ORIGIN.toml": "bbcd3ddb3d9e41b4315383e30b4739b7ecfddac5bb759fe366ea1d1f1956efb2",
    **{f"image/apfs-tools/scripts/{name}.py.license":
       "a6d53329e9df9c7055885726ac6afb8ff3d1acb5a4e1d308f66cef7ebc1e17df"
       for name in ("apfs-add-volumes", "data_store", "grow-data-store")},
}
VOLUME_PINS = {
    "opt/UniXNU/scripts/unixnu/udif.py": "c3a2111c2188fb8a9bf0bfdf3675662520688233ba3bbf0ebf9ccb900de10e19",
    "opt/UniXNU/scripts/unixnu/util.py": "15622a2ed37edd9314836841f702d302dff01d7fd7799e10da182587d2b236cf",
    "usr/share/doc/UniXNU/LICENSE": "5b1d3d911103cb0f41641ec0964c5ac1f7e229f57aa072b6ac38bae913a1307b",
    "opt/iceland/image/system_disk.py": "778080ad9d77c97beb18fa221d9da020ec1f240131d07e81af84cb46afaba2c3",
    "opt/iceland/image/packed_ramdisk.py": "1ff29ca0e85eedf103b1ab870736b5bf0013588c26d0a410b02aa4c84c0a8d7e",
    "opt/iceland/image/apfs-tools/scripts/apfs-add-volumes.py":
        "fc2c1f0ad83ec7fdf72183edb6998c145342f9e2b4fe05efa3a61525dcc6642f",
    "opt/iceland/image/apfs-tools/scripts/data_store.py":
        "73f650001fb4f65605b73192e2e1b032711484c47b216754d0ac4b8c4e9577c7",
    "opt/iceland/image/apfs-tools/scripts/grow-data-store.py":
        "b7300159678c969794960c001fe3187cb7d84b3af8c9cf6e6d4da038f89c7323",
    **{"opt/iceland/" + name: digest for name, digest in VOLUME_NOTICES.items()},
    "opt/iceland/bin/apfsck": "861d6f63f6dc5d903e0a65e29cc82ca0a262cb03c9cb1f701c69cdd9cbb800ff",
    "opt/iceland/bin/mkapfs": "374763ac89930643bbae600f709e29fc212de2be48d2ae1b829c231f128cc00a",
    "lib/modules/apfs.ko": "879909791c2cd802a18ddee873ae3b446b17f41d9dd251060f10968e3d7e9723",
    "usr/share/doc/apple_aea/GPL-2": "8177f97513213526df2cf6184d8ff986c675afb514d4e68a404010521b880643",
}
ONLINE_FILES = (
    "opt/UniXNU/profiles/os/macos-27.3-26C5035r/profile.toml",
    "opt/UniXNU/kits/XnuPrelink/fixtures/fileset-26C5035r-symbols.json",
    "usr/share/doc/XnuPrelink/LICENSE",
    *(f"opt/UniXNU/kits/XnuPrelink/{tool}.py" for tool in
      ("emit_prelink", "fileset_emit", "fileset_layout", "fileset_match", "fileset_names",
       "fileset_segmented", "fileset_shape", "kc_image", "native_prelink")),
    "opt/iceland/apple_aea.py", "lib/liblzfse.so.1", "lib/modules/apfs.ko",
    "opt/iceland/bin/apfsck", "opt/iceland/bin/mkapfs", "usr/bin/unshare",
    "usr/sbin/mke2fs", "usr/sbin/e2fsck", "etc/mke2fs.conf",
    "usr/lib/python3/dist-packages/cryptography/hazmat/bindings/_rust.abi3.so",
    "usr/lib/aarch64-linux-gnu/ossl-modules/legacy.so",
)
OPERATOR = "etc/iceland/operator-enabled"
DIAG = "etc/iceland/usb-host.pub"
# Validate the embedded runtime independently of the build host. The original
# four-file, read-only bundle predates the stock installer and origin verifier.
COMMON_MODULES = (
    "backup",
    "center",
    "diag",
    "health",
    "layout",
    "ncm",
    "probe",
    "screen",
    "update",
    "usb",
    "wifi",
)
INSTALL_MODULES = (
    "fresh",
    "stock_gpt",
    "firstboot",
    "clean",
    "media",
    "origin",
    "transaction",
    "install_ui",
    "online",
    "apple",
    "account",
    "local",
    "adt",
    "components",
    "esp",
    "link",
    "rebuild",
)
NATIVE = {
    "product": "canoe",
    "version-bootloader": "",
    "is-userspace": "no",
    "current-slot": "b",
    "unlocked": "yes",
    "partition-size:boot_b": "0x6000000",
    "partition-size:super": "0x3df000000",
    "slot-unbootable:b": "no",
    "slot-successful:b": "yes",
    "battery-soc-ok": "yes",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _read(path, limit):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit, f"invalid input: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        require(os.path.samestat(before, os.fstat(stream.fileno())), "input replaced while opening")
        data = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
        require(
            len(data) == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns,
            "input changed during read",
        )
        return data


def _loader_version(data, first_install):
    require(PAGE < len(data) < 1 << 20, "unexpected RAM loader length")
    size = struct.unpack_from("<I", data, 8)[0]
    expected = struct.pack("<8s9I", b"ANDROID!", size, 0, 0, 1584, 0, 0, 0, 0, 4)
    require(
        data[:PAGE] == expected.ljust(PAGE, b"\0")
        and len(data) == PAGE + size + (-size % PAGE)
        and not any(data[PAGE + size :]),
        "invalid Android v4 RAM loader",
    )
    gz = zlib.decompressobj(31)
    raw = gz.decompress(data[PAGE : PAGE + size], (8 << 20) + 1)
    require(gz.eof and not gz.unused_data and len(raw) <= 8 << 20, "invalid RAM loader stream")
    env = raw.split(b"\0")
    commands = [s for s in env if s.startswith(b"bootcmd=")]
    versions = [s for s in env if re.fullmatch(rb"U-Boot [0-9]{4}\.[0-9]{2}[-+.a-zA-Z0-9]*", s)]
    require(
        commands == [f"bootcmd=echo {MARKER}; run fastboot_loop".encode()]
        and len(versions) == 1
        and all(
            s in raw
            for s in (
                b"ice.abl_slot=a",
                b"ice.abl_slot=b",
                b"${abl_slot_arg}",
                b"rdinit=/rescue/mainline-init",
            )
        ),
        "unexpected U-Boot RAM profile",
    )
    require(
        all((key in raw) == first_install for key in (b"ice.abl_unlocked=1", b"${abl_unlock_arg}")),
        "RAM loader does not match first-install mode",
    )
    base = [s.partition(b"=")[2] for s in env if s.startswith(b"kit_bootargs=")]
    launch = [s for s in env if s.startswith(b"fastboot_android=")]
    args = b"${kit_bootargs} ${abl_slot_arg}" + (b" ${abl_unlock_arg} gpt" if first_install else b"")
    require(
        len(base) == 1
        and not any(arg.startswith(b"gpt") for arg in base[0].split())
        and len(launch) == 1
        and re.findall(rb"\bsetenv bootargs ([^;]*);", launch[0]) == [args],
        "unexpected RAM boot arguments or backup GPT scan mode",
    )
    return versions[0].decode("ascii")


def _segments(kit):
    require(
        PAGE < len(kit) <= LIMIT
        and len(kit) % PAGE == 0
        and kit[:8] == b"ANDROID!"
        and kit[48:64] == b"opd2513-maint".ljust(16, b"\0"),
        "invalid Android EFI kit",
    )
    kernel, ka, ram, ra, second, sa, tags, pages, version = struct.unpack_from("<9I", kit, 8)
    recovery, offset, header, dtb, da = struct.unpack_from("<IQIIQ", kit, 1632)
    require(
        (ka, ra, second, sa, tags, pages, version, recovery, offset, header, da)
        == (0x80080000, 0x81000000, 0, 0, 0x80000100, PAGE, 2, 0, 0, 1660, 0x81F00000)
        and not any(kit[64:576] + kit[608:1632] + kit[1660:PAGE]),
        "unexpected EFI layout or arguments",
    )
    pos, segments = PAGE, []
    view = memoryview(kit)
    for size in (kernel, ram, dtb):
        end = pos + size
        following = end + (-end % PAGE)
        require(size > 0 and following <= len(view) and not any(view[end:following]), "invalid EFI segment")
        segments.append(view[pos:end])
        pos = following
    image, ramdisk, tree = segments
    tree = bytes(tree)
    require(
        pos == len(view)
        and image[:2] == b"MZ"
        and image[56:60] == b"ARM\x64"
        and ramdisk[:4] == b"\x02\x21\x4c\x18",
        "unexpected kernel, initramfs or trailing data",
    )
    require(
        tree[:8] == struct.pack(">II", 0xD00DFEED, len(tree))
        and b"oneplus,iceland-cn\0" in tree
        and b"qcom,kaanapali\0" in tree
        and any(m in tree for m in (b"OnePlus Pad 3 Pro (OPD2513)\0", b"OnePlus Pad 3 Pro OPD2513\0")),
        "unexpected board DTB",
    )
    return image, ramdisk, tree


def _inflate(data):
    # Bound expansion. Never extract archive paths to the host filesystem.
    limit = 512 << 20
    with tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        with sp.Popen(["lz4", "-q", "-d", "-c"], stdin=source, stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
            try:
                raw = proc.stdout.read(limit + 1)
                require(len(raw) <= limit and proc.wait(timeout=30) == 0, "invalid or oversized initramfs")
            finally:
                if proc.poll() is None:
                    proc.kill()
    return raw


def _members(raw):
    entries, pos = {}, 0
    while True:
        h = raw[pos : pos + 110]
        require(re.fullmatch(rb"070701[0-9A-Fa-f]{104}", h), "invalid newc archive")
        mode, length, count = (int(h[i : i + 8], 16) for i in (14, 54, 94))
        pos += 110
        require(1 < count <= 4096 and pos + count <= len(raw) and not raw[pos + count - 1], "bad name")
        name = raw[pos : pos + count - 1].decode()
        path = PurePosixPath(name)
        require(
            not path.is_absolute()
            and ".." not in path.parts
            and str(path) == name
            and "\0" not in name
            and name not in entries,
            "ambiguous initramfs path",
        )
        pos = (pos + count + 3) & ~3
        content = memoryview(raw)[pos : pos + length]
        pos = (pos + length + 3) & ~3
        require(len(content) == length and pos <= len(raw), "truncated newc member")
        if name == "TRAILER!!!":
            require(not length and not any(memoryview(raw)[pos:]), "unexpected second archive")
            break
        require(stat.S_ISREG(mode) or stat.S_ISLNK(mode) or stat.S_ISDIR(mode), "special archive member")
        require(len(entries) < 65536, "too many archive members")
        entries[name] = (mode, content)
    for name in entries:
        for parent in PurePosixPath(name).parents:
            if str(parent) in entries:
                require(stat.S_ISDIR(entries[str(parent)][0]), "non-directory initramfs parent")
    return entries


def describe(files, *, resident, legacy=False):
    """Inspect the actual embedded bytes, shared by the builder and host checker."""
    kit = files[KIT]
    kernel, ramdisk, dtb = _segments(kit)
    raw = _inflate(ramdisk)
    entries = _members(raw)
    regular = {k: data for k, (mode, data) in entries.items() if stat.S_ISREG(mode)}
    require(
        "init" in entries
        and stat.S_ISLNK(entries["init"][0])
        and entries["init"][1] == b"rescue/mainline-init"
        and regular.get("rescue/mainline-init")
        and regular.get("opt/iceland/tablet.py")
        and regular.get("etc/iceland/update.pub")
        and "opt/iceland/iceland_sign.py" not in entries,
        "missing Iceland UI or invalid init",
    )
    operator, first, diagnostics = (key in entries for key in (OPERATOR, FIRST, DIAG))
    version = _loader_version(files[LOADER], first)
    require(not operator or (regular.get(OPERATOR) == b"v0.2" and not diagnostics), "invalid operator mode")
    if VOLUME in entries:
        require(regular.get(FIRST) == VOLUME_MODE and not (operator or diagnostics or resident),
                "offline volume profile cannot enable operations")
    elif first:
        require(
            regular.get(FIRST) == b"OPD2513-stock-v1" and operator and not resident,
            "first install requires a non-resident operator image",
        )
    required = {
        "opt/UniXNU/scripts/dual_sys/gpt.py",
        "opt/UniXNU/drivers/DarwinBoot/Test/packed_ramdisk.py",
        *(f"opt/iceland/iceland_{name}.py" for name in COMMON_MODULES),
    }
    if b"import iceland_clock" in regular.get("opt/iceland/tablet.py", b""):
        required.add("opt/iceland/iceland_clock.py")
    extended = {f"opt/iceland/iceland_{name}.py" for name in INSTALL_MODULES}
    if ONLINE in entries:
        require(first and regular.get(ONLINE) == b"OPD2513-online-v1", "online tools require first install")
        required.update(ONLINE_FILES)
    volumes = {f"opt/iceland/iceland_{name}.py" for name in VOLUME_MODULES}
    reference = {k for k in entries if k.startswith("opt/iceland/image/") and not stat.S_ISDIR(entries[k][0])}
    if VOLUME in entries or volumes.intersection(entries) or reference:
        require(not legacy and ONLINE in entries and regular.get(VOLUME) == VOLUME_MODE,
                "missing or invalid offline volume profile")
        require(not any(k.startswith(("opt/iceland-private/", "opt/offline/", "opt/provision/")) for k in entries),
                "offline volume rehearsal cannot include installation inputs")
        require(reference == {k for k in VOLUME_PINS if k.startswith("opt/iceland/image/")},
                "missing or unexpected volume reference files")
        for name, digest in VOLUME_PINS.items():
            require(regular.get(name) and sha(regular[name]) == digest, f"missing or changed volume dependency: {name}")
        required.update(volumes)
    if legacy and not first and not operator and not resident:
        # The older diagnostic runtime does not import the online path.
        optional = {f"opt/iceland/iceland_{name}.py" for name in
                    ("online", "apple", "account", "local", "adt", "components", "esp", "link", "rebuild")}
        if not optional.intersection(entries):
            extended -= optional
    if not legacy or first or operator or resident or extended.intersection(entries):
        required.update(extended)
    for name in sorted(required):
        require(regular.get(name), f"missing or empty RAM module: {name}")
    return {
        "device": "OPD2513",
        "ram_console_marker": MARKER,
        "loader_version": version,
        "operator_prerequisite": operator,
        "first_install": first,
        "resident": resident,
        "usb_diagnostics": diagnostics,
        "gui_included": True,
        "remote_login": False,
        "persistent_writes_on_boot": False,
        "kernel_sha256": sha(kernel),
        "dtb_sha256": sha(dtb),
        "initramfs_sha256": sha(ramdisk),
        "kit_bytes": len(kit),
        "kit_blocks_4096": len(kit) // PAGE,
        "limit_bytes": LIMIT,
        "cpio_bytes": len(raw),
        "cpio_sha256": sha(raw),
        "entries": len(entries),
        "sha256": {name: sha(files[name]) for name in (LOADER, KIT)},
        "sources": {k: sha(v) for k, v in regular.items() if k.startswith(("opt/", "etc/iceland/"))},
    }


def _unique(items):
    require(len(dict(items)) == len(items), "duplicate manifest key")
    return dict(items)


def check(directory, expected=None, *, first_install=False):
    root = Path(directory)
    require(root.is_dir() and not root.is_symlink(), "expected RAM build directory")
    raw = _read(root / "manifest.json", 65536)
    require(expected is None or sha(raw) == expected, "manifest SHA-256 mismatch")
    doc = json.loads(raw, object_pairs_hook=_unique)
    require(isinstance(doc, dict) and isinstance(doc.get("sha256"), dict), "invalid manifest")
    hashes = doc["sha256"]
    legacy = set(hashes) == set(LIMITS)
    require(legacy or set(hashes) == {LOADER, KIT}, "unexpected RAM image inventory")
    require(
        {p.name for p in root.iterdir()} == set(hashes) | {"manifest.json", "SHA256SUMS"},
        "unexpected RAM bundle contents",
    )
    sums = _read(root / "SHA256SUMS", 4096).decode("ascii").splitlines()
    require(sorted(sums) == sorted(f"{v}  {k}" for k, v in hashes.items()), "invalid SHA256SUMS")
    files = {}
    for name, digest in hashes.items():
        blob = _read(root / name, LIMITS[name])
        require(sha(blob) == digest, f"digest mismatch: {name}")
        if name in (LOADER, KIT):
            files[name] = blob
    del blob
    actual = describe(files, resident=False, legacy=legacy)
    offline = VOLUME in actual["sources"]
    require(
        actual["first_install"] is first_install and actual["operator_prerequisite"] is (first_install and not offline),
        "select the read-only profile or explicitly request a stock first install",
    )
    if legacy:
        require(
            hashes[RAMDISK] == actual["initramfs_sha256"]
            and type(doc.get("limit_bytes")) is int
            and actual["kit_bytes"] <= doc["limit_bytes"] <= LIMIT,
            "legacy initramfs or size mismatch",
        )
    for key, value in actual.items():
        if legacy and key in ("sha256", "limit_bytes"):
            continue
        if (
            legacy
            and key not in doc
            and (
                key in ("loader_version", "initramfs_sha256", "resident")
                or (key == "first_install" and not first_install)
            )
        ):
            continue
        require(type(doc.get(key)) is type(value) and doc[key] == value, f"manifest mismatch: {key}")
    return files, {
        "status": "offline-verified",
        "device": "OPD2513",
        "manifest_sha256": sha(raw),
        "digest_pinned": expected is not None,
        "first_install": first_install,
        "images": actual["sha256"],
        "loader_version": actual["loader_version"],
        **({"volume_offline": True} if offline else {}),
    }


def _fastboot(*args):
    """Whitelist discovery, specific readbacks and the two RAM boot forms."""
    transfer = False
    stage = "USB discovery"
    if args != ("devices", "-l"):
        require(len(args) == 4 and args[0] == "-s", "unsupported Fastboot arguments")
        _, target, op, value = args
        native = bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", target))
        usb = bool(re.fullmatch(r"usb:[A-Za-z0-9._:-]+", target))
        transfer = (
            op == "boot"
            and Path(value).is_absolute()
            and ((native and Path(value).name == LOADER) or (usb and Path(value).name == KIT))
        )
        require(
            transfer
            or (native and op == "getvar" and value in (*NATIVE, "serialno"))
            or (usb and (op, value) in (("getvar", "version-bootloader"), ("oem", "console"))),
            "unsupported Fastboot operation",
        )
        stage = "RAM transfer" if transfer else f"{op} {value}"
    result = sp.run(
        ["fastboot", *args],
        check=False,
        stdin=sp.DEVNULL,
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        text=True,
        errors="replace",
        timeout=120 if transfer else 10,
    )
    require(
        result.returncode == 0 and not re.search(r"(?i)\bFAILED\b|fastboot: error:", result.stdout),
        f"Fastboot failure during {stage}",
    )
    return result.stdout


def _device():
    lines = [line.split() for line in _fastboot("devices", "-l").splitlines() if line.strip()]
    if not lines:
        return None
    require(
        len(lines) == 1
        and len(lines[0]) == 3
        and lines[0][1] == "fastboot"
        and re.fullmatch(r"usb:[A-Za-z0-9._:-]+", lines[0][2]),
        "connect exactly one USB tablet",
    )
    return lines[0][0], lines[0][2]


def _var(target, key, expected):
    raw = _fastboot("-s", target, "getvar", key)
    prefix = key + ":"
    values = [line[len(prefix) :].strip() for line in raw.splitlines() if line.startswith(prefix)]
    if key.startswith("partition-size:"):
        require(
            len(values) == 1
            and re.fullmatch(r"0[xX][a-fA-F0-9]{1,16}", values[0])
            and int(values[0], 16) == int(expected, 16),
            f"unexpected ABL {key}",
        )
    else:
        require(values == [expected], f"unexpected Fastboot {key}")


def _transfer(target, path, digest):
    require(sha(_read(path, LIMITS[path.name])) == digest, "staged RAM image changed")
    response = _fastboot("-s", target, "boot", str(path))
    actions = re.findall(r"(?m)^(Sending 'boot\.img'|Booting)\s+[^\n]*?\bOKAY\b", response)
    require(actions == ["Sending 'boot.img'", "Booting"], "missing or ambiguous RAM acknowledgement")


def _send(paths, report):
    require(not report.get("volume_offline"), "offline volume rehearsal only, RAM transfer disabled")
    initial = _device()
    require(
        initial and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", initial[0]),
        "expected native Android bootloader over USB",
    )
    serial, usb = initial
    for name, expected in NATIVE.items():
        _var(serial, name, expected)
    _var(serial, "serialno", serial)
    require(_device() == initial, "USB target changed during ABL checks")
    _transfer(serial, paths[LOADER], report["images"][LOADER])
    for _ in range(60):
        time.sleep(0.5)
        found = _device()
        if not found or found == initial:
            continue
        require(found[1] == usb and set(found[0]) == {"?"}, "unrecognized RAM USB target")
        break
    else:
        raise ValueError("RAM U-Boot did not appear on the same USB port")
    _var(usb, "version-bootloader", report["loader_version"])
    lines = [
        line.removeprefix("(bootloader) ").strip()
        for line in _fastboot("-s", usb, "oem", "console").splitlines()
    ]
    modes = [line for line in lines if line.startswith("ABL boot mode:")]
    models = [line for line in lines if line.startswith("Model:")]
    require(
        lines.count(MARKER) == 1
        and models == ["Model: OnePlus Pad 3 Pro OPD2513"]
        and len(modes) == 1
        and modes[0].startswith("ABL boot mode: normal (")
        and any("starting U-Boot fastboot over USB" in line for line in lines),
        "unexpected model, ABL mode or RAM loader in console",
    )
    require(_device() == found, "RAM recipient changed before transfer")
    _transfer(usb, paths[KIT], report["images"][KIT])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", help="independent digest from the trusted build")
    parser.add_argument("--boot", action="store_true", help="send two temporary RAM images")
    parser.add_argument("--first-install", action="store_true", help="expect the stock first-install UI")
    args = parser.parse_args(argv)
    if args.boot and not args.manifest_sha256:
        parser.error("--boot requires a trusted --manifest-sha256")
    try:
        files, report = check(args.directory, args.manifest_sha256, first_install=args.first_install)
        if args.boot:
            with tempfile.TemporaryDirectory(prefix="iceland-ram-") as tmp:
                paths = {name: Path(tmp).resolve() / name for name in files}
                for name, path in paths.items():
                    with path.open("xb") as stream:
                        stream.write(files[name])
                    path.chmod(0o400)
                _send(paths, report)
            report["status"] = "two-ram-transfers-accepted"
        print(json.dumps(report, indent=2))
    except sp.SubprocessError:
        parser.error("host tool failed or timed out")
    except (ValueError, OSError, struct.error, zlib.error, RecursionError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
