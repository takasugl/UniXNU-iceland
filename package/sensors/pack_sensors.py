#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build the private OPD2513 sensor file table from the validated Linux layout.

Run with --input SENSOR_WORK --out NEW_PRIVATE_DIRECTORY. Compile the resulting
IcelandRegistry.S and include IcelandRegistry.h from the FastRPC implementation.
The output and any linked result are tied to one device and must stay local.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile


VENDOR = "vendor/etc/sensors"
ODM = "odm/etc/sensor/config"
PERSIST = "mnt/vendor/persist/sensors"
REGISTRY = "registry/registry"
SOC = "sys/devices/soc0"
MODULE = "sns_tppe.so"
SOC_KEYS = {"soc_id", "revision", "hw_platform", "platform_version",
            "platform_subtype", "platform_subtype_id", "machine"}
CAL_FILES = {"cam_registry_dump.txt", "sensors_list.txt", "odp/sns_odp_version",
             "registry/sns_reg_version", "registry/parsed_file_list.csv"}
REG_KEYS = {"alsps_hw_stk36c01", "default_sensors.ambient_light", "sns_reg_config",
            "alsps_platform.als.fac_cal", "sns_dynamic_libraries.dyn_lib_1"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def local_file(root: Path, relative: str) -> Path:
    path = root / relative
    require(path.resolve(strict=True) == path and path.is_file(), "expected a regular local file")
    return path


def read(root: Path, relative: str, limit: int) -> bytes:
    path = local_file(root, relative)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "file exceeds the FastRPC size limit")
    return data


def socinfo(root: Path) -> dict[str, bytes]:
    """Read only board metadata, never extract the build archive."""
    prefix = "sensor-files/socinfo/"
    if (root / prefix).exists():
        values = {key: read(root, prefix + key, 128) for key in SOC_KEYS}
    else:
        values = {}
        with tarfile.open(local_file(root, "fedora-build-work.tar.gz"), "r|gz") as archive:
            for item in archive:
                key = item.name.removeprefix(prefix)
                if item.name != prefix + key or key not in SOC_KEYS:
                    continue
                require(item.isfile() and key not in values and 0 < item.size <= 128,
                        "invalid or duplicate SoC metadata")
                with archive.extractfile(item) as stream:
                    values[key] = stream.read()
    require(values.keys() == SOC_KEYS and all(v.strip() and b"\0" not in v for v in values.values()),
            "incomplete SoC metadata")
    require(values["soc_id"].strip() == b"661" and values["hw_platform"].strip() == b"MTP"
            and b"OPD2513" in values["machine"], "wrong SoC or board")
    return values


def inventory(root: Path, subdir: str) -> set[str]:
    base = root / subdir
    require(base.resolve(strict=True) == base and base.is_dir(), "invalid sensor directory")
    names = set()
    for directory, folders, files in os.walk(base):
        for leaf in folders + files:
            path = Path(directory) / leaf
            require(not path.is_symlink() and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", leaf),
                    "unsafe sensor file name or symlink")
        names.update(str((Path(directory) / leaf).relative_to(base)) for leaf in files)
    return names


def check_names(names):
    require(len({name.lower() for name in names}) == len(names), "case-insensitive path collision")
    require(all(len(name) < 159 and len(Path(name).name) < 128 for name in names),
            "path exceeds the FastRPC size limit")


def collect(source: Path) -> dict[str, bytes]:
    root = source.resolve(strict=True)
    manifest = json.loads(read(root, "sensor-files-manifest.json", 1024 * 1024))
    require(manifest["device"] == "OPD2513", "wrong sensor manifest")
    records = {entry["path"]: entry for entry in manifest["files"]}
    require(len(records) == len(manifest["files"]), "duplicate manifest entries")

    def verified(name):
        record = records.get(name)
        data = read(root, "sensor-files/" + name, 512 * 1024 if name.startswith("dsp/") else 32768)
        require(record and record["bytes"] == len(data)
                and record["sha256"] == hashlib.sha256(data).hexdigest(),
                "sensor input failed manifest verification")
        return data

    files = {f"{SOC}/{key}": value for key, value in socinfo(root).items()}
    configs = inventory(root, "sensor-files/sensors")
    groups = {"config": (100, f"{VENDOR}/config"), "odm-config": (12, ODM)}
    other = {"sns_reg_config", "sns_reg.conf", "hals.conf"}
    for subdir, (count, prefix) in groups.items():
        group = {name for name in configs if name.startswith(subdir + "/") and name.count("/") == 1}
        require(len(group) == count, "incomplete vendor or ODM configuration")
        for name in group:
            files[f"{prefix}/{Path(name).name}"] = verified("sensors/" + name)
        configs -= group
    require(configs == other, "unexpected sensor configuration layout")
    for name in other:
        files[f"{VENDOR}/{name}"] = verified("sensors/" + name)
    config = files[f"{VENDOR}/sns_reg_config"]
    require(config == files[f"{VENDOR}/sns_reg.conf"] and b"file=config=/odm/etc/sensor/config" in config
            and b"version=2" in config.splitlines() and f"{ODM}/json_list" in files
            and f"{ODM}/kaanapali_mtp_alsps_hw_stk36c01.json" in files, "invalid registry configuration")

    calibration = inventory(root, "calibration/sensors")
    registry = {Path(name).name for name in calibration if str(Path(name).parent) == REGISTRY}
    require(len(registry) == 404 and REG_KEYS <= registry and
            calibration == CAL_FILES | {f"{REGISTRY}/{name}" for name in registry},
            "incomplete OPD2513 calibration copy")
    require(sum(len(key) + 1 for key in registry) <= 32768, "registry directory is too large")
    for name in calibration:
        files[f"{PERSIST}/{name}"] = read(root, "calibration/sensors/" + name, 32768)

    # Only one DSP module is named in both the board profile and the calibrated
    # dynamic-library entry. Do not bundle other DSP executables or audio codecs.
    require(MODULE.encode() in files[f"{VENDOR}/config/kaanapali_dynamic_sensors.json"]
            and MODULE.encode() in files[f"{PERSIST}/{REGISTRY}/sns_dynamic_libraries.dyn_lib_1"],
            "dynamic sensor module is not selected for this board")
    module = verified("dsp/adsp/" + MODULE)
    require(module.startswith(b"\x7fELF\x01\x01") and module[16:20] == b"\x03\x00\xa4\x00",
            "expected a Hexagon shared object")
    require(all(b"\0" not in data for data in files.values()), "invalid sensor text")
    files["usr/lib/qcom/adsp/" + MODULE] = module
    check_names(files)
    return files


def build(source: Path, output: Path) -> tuple[int, int]:
    require(not output.is_symlink() and not output.exists(), "use a new output directory")
    output = output.resolve()
    require(not any((p / ".git").exists() for p in output.parents),
            "private sensor output must be outside Git")
    require(all(c.isprintable() and c not in '"\\' for c in str(output)), "invalid assembler path")
    files = collect(source)
    names, data, rows = bytearray(), bytearray(), []
    for name, value in sorted(files.items()):
        rows.append(f"    {{ kShengSensorRegPaths + {len(names)}u, "
                    f"kShengSensorRegBlob + {len(data)}u, {len(value)}u }},")
        names.extend(name.encode("ascii") + b"\0")
        data.extend(value)
    header = """/* Private build. Do not distribute. */
#ifndef ICELAND_REGISTRY_H
#define ICELAND_REGISTRY_H
#include "IcelandVfs.h"
#ifdef __cplusplus
extern "C" {
#endif
extern const char kShengSensorRegPaths[];
extern const uint8_t kShengSensorRegBlob[];
#ifdef __cplusplus
}
#endif
#if defined(__APPLE__)
__attribute__((section("__DATA,__firmware")))
#endif
static const ShengSensorRegFile kShengSensorRegFiles[] = {
""" + "\n".join(rows) + f"""
}};
static const uint32_t kShengSensorRegFileCount = {len(rows)}u;
#endif
"""
    assembly = """/* Private build. Do not distribute. */
#if defined(__APPLE__)
.section __DATA,__firmware
#define LABEL(x) _##x
#else
.section .rodata
#define LABEL(x) x
#endif
"""
    outputs = {"IcelandRegistry.h": header.encode()}
    for symbol, payload in (("Paths", names), ("Blob", data)):
        filename = f"IcelandRegistry.{symbol.lower()}"
        outputs[filename] = payload
        label = f"LABEL(kShengSensorReg{symbol})"
        assembly += f'.p2align 4\n.globl {label}\n{label}:\n.incbin "{output / filename}"\n'
    outputs["IcelandRegistry.S"] = assembly.encode()
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        for filename, content in outputs.items():
            path = Path(tmp) / filename
            path.write_bytes(content)
            path.chmod(0o600)
        Path(tmp).rename(output)
    return len(files), len(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    try:
        count, size = build(options.input, options.out)
    except (ValueError, KeyError, TypeError, OSError, tarfile.TarError) as exc:
        parser.error(str(exc))
    print(f"Private OPD2513 registry, {count} files, {size} payload bytes")
