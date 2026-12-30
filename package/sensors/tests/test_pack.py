# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic inputs only. Never copy device data into the test tree."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "pack_sensors.py"
SPEC = importlib.util.spec_from_file_location("pack_sensors", SOURCE)
pack = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pack)


def synthetic(root):
    def write(name, data):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    files = {}
    for group, size in (("config", 99), ("odm-config", 10)):
        for index in range(size):
            files[f"sensors/{group}/test{index}.json"] = f"{group}{index}".encode()
    config = b"version=2\nfile=config=/odm/etc/sensor/config\n"
    files.update({
        "sensors/sns_reg_config": config,
        "sensors/sns_reg.conf": config,
        "sensors/hals.conf": b"",
        "sensors/config/kaanapali_dynamic_sensors.json": b"sns_tppe.so",
        "sensors/odm-config/json_list": b"one",
        "sensors/odm-config/kaanapali_mtp_alsps_hw_stk36c01.json": b"sensor",
        "dsp/adsp/sns_tppe.so": b"\x7fELF\x01\x01" + bytes(10) + b"\x03\x00\xa4\x00",
        "dsp/adsp/not_a_sensor.so": b"unrelated",
    })
    manifest = {"device": "OPD2513", "files": []}
    for name, data in files.items():
        write("sensor-files/" + name, data)
        manifest["files"].append({"path": name, "bytes": len(data),
                                  "sha256": hashlib.sha256(data).hexdigest()})
    write("sensor-files-manifest.json", json.dumps(manifest).encode())
    for key in pack.SOC_KEYS:
        value = {"soc_id": b"661\n", "hw_platform": b"MTP\n", "machine": b"OPD2513"}.get(key, b"1\n")
        write("sensor-files/socinfo/" + key, value)
    for key in pack.CAL_FILES:
        write("calibration/sensors/" + key, b"sample")
    for key in pack.REG_KEYS | {f"test{i}" for i in range(404 - len(pack.REG_KEYS))}:
        value = b"sns_tppe.so" if key == "sns_dynamic_libraries.dyn_lib_1" else key.encode()
        write("calibration/sensors/registry/registry/" + key, value)


class SensorPackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "private files"
        self.source = self.root / "source"
        synthetic(self.source)
        self.leaf = self.source / "calibration/sensors/registry/registry/test1"

    def test_virtual_names_and_module_selection(self):
        files = pack.collect(self.source)
        self.assertEqual(len(files), 532)
        self.assertEqual(files["odm/etc/sensor/config/test0.json"], b"odm-config0")
        self.assertEqual(files["vendor/etc/sensors/config/test0.json"], b"config0")
        self.assertTrue(files["vendor/etc/sensors/sns_reg_config"].startswith(b"version=2"))
        self.assertEqual(files["mnt/vendor/persist/sensors/registry/registry/sns_reg_config"],
                         b"sns_reg_config")
        self.assertEqual([p for p in files if p.endswith(".so")], ["usr/lib/qcom/adsp/sns_tppe.so"])
        self.assertEqual(files["sys/devices/soc0/soc_id"], b"661\n")

    def test_archive_metadata_only(self):
        src = self.source / "sensor-files/socinfo"
        with tarfile.open(self.source / "fedora-build-work.tar.gz", "w:gz") as archive:
            archive.add(src, arcname="sensor-files/socinfo")
            other = tarfile.TarInfo("../ignore")
            other.size = 1
            archive.addfile(other, io.BytesIO(b"x"))
        shutil.rmtree(src)
        self.assertEqual(pack.socinfo(self.source)["soc_id"], b"661\n")
        self.assertFalse((self.root / "ignore").exists())

    def test_archive_link_rejected(self):
        shutil.rmtree(self.source / "sensor-files/socinfo")
        with tarfile.open(self.source / "fedora-build-work.tar.gz", "w:gz") as archive:
            link = tarfile.TarInfo("sensor-files/socinfo/soc_id")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/hosts"
            archive.addfile(link)
        with self.assertRaisesRegex(ValueError, "SoC metadata"):
            pack.socinfo(self.source)

    def test_wrong_board(self):
        (self.source / "sensor-files/socinfo/soc_id").write_text("519\n")
        with self.assertRaisesRegex(ValueError, "wrong SoC"):
            pack.collect(self.source)

    def test_missing_calibration(self):
        self.leaf.unlink()
        with self.assertRaisesRegex(ValueError, "calibration"):
            pack.build(self.source, self.out)
        self.assertFalse(self.out.exists())

    def test_missing_als_despite_correct_count(self):
        (self.leaf.parent / "default_sensors.ambient_light").rename(self.leaf.parent / "unrelated")
        with self.assertRaisesRegex(ValueError, "calibration"):
            pack.collect(self.source)

    def test_wrong_module(self):
        (self.source / "sensor-files/dsp/adsp/sns_tppe.so").write_bytes(b"mismatch")
        with self.assertRaisesRegex(ValueError, "manifest"):
            pack.collect(self.source)

    def test_vendor_digest(self):
        (self.source / "sensor-files/sensors/odm-config/test0.json").write_bytes(b"odm-config1")
        with self.assertRaisesRegex(ValueError, "manifest"):
            pack.collect(self.source)

    def test_calibration_symlink(self):
        self.leaf.unlink()
        self.leaf.symlink_to(self.leaf.parent / "test2")
        with self.assertRaisesRegex(ValueError, "symlink"):
            pack.collect(self.source)

    def test_oversize_calibration(self):
        self.leaf.write_bytes(b"x" * 32769)
        with self.assertRaisesRegex(ValueError, "size limit"):
            pack.collect(self.source)

    def test_case_collision(self):
        with self.assertRaisesRegex(ValueError, "collision"):
            pack.check_names(["a/ABC", "a/abc"])

    def test_output_boundaries(self):
        (self.root / "tree").mkdir()
        (self.root / "tree/.git").write_text("gitdir: elsewhere")
        with self.assertRaisesRegex(ValueError, "outside Git"):
            pack.build(self.source, self.root / "tree/objects/private")
        self.out.mkdir()
        with self.assertRaisesRegex(ValueError, "new output"):
            pack.build(self.source, self.out)

    def test_private_deterministic_payload(self):
        files = pack.collect(self.source)
        count, size = pack.build(self.source, self.out)
        self.assertEqual(count, len(files))
        self.assertEqual(size, sum(len(v) for v in files.values()))
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        for path in self.out.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        names = (self.out / "IcelandRegistry.paths").read_bytes().split(b"\0")
        self.assertEqual(names, [name.encode() for name in sorted(files)] + [b""])
        self.assertEqual((self.out / "IcelandRegistry.blob").read_bytes(),
                         b"".join(files[name] for name in sorted(files)))
        header = (self.out / "IcelandRegistry.h").read_text()
        assembly = (self.out / "IcelandRegistry.S").read_text()
        self.assertIn('section("__DATA,__firmware")', header)
        self.assertIn(".section __DATA,__firmware", assembly)

    @unittest.skipUnless(shutil.which("clang"), "requires a local C compiler")
    def test_linked_table(self):
        pack.build(self.source, self.out)
        (self.root / "probe.c").write_text("""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "IcelandRegistry.h"
static void *allocate(void *ctx, size_t n) { (void)ctx; return malloc(n); }
static void release(void *ctx, void *p) { (void)ctx; free(p); }
int main(void) {
    ShengSensorsVfs v;
    sheng_sns_vfs_init(&v, kShengSensorRegFiles, kShengSensorRegFileCount, allocate, release, NULL);
    for (unsigned i = 0; i < kShengSensorRegFileCount; i++) {
        const ShengSensorRegFile *f = &kShengSensorRegFiles[i];
        char path[160];
        snprintf(path, sizeof path, "/%s", f->path);
        uint8_t *data = NULL;
        uint32_t n = 0;
        if (sheng_sns_vfs_read(&v, path, &data, &n) || n != f->size) return 2;
        int dir = 0;
        uint64_t size = 0;
        if (sheng_sns_vfs_stat(&v, path, &dir, &size) || dir || size != n) return 3;
        fwrite(f->path, 1, strlen(f->path) + 1, stdout);
        if (n) fwrite(data, 1, n, stdout);
        free(data);
    }
    sheng_sns_vfs_shutdown(&v);
    return ferror(stdout);
}
""")
        executable = self.root / "probe"
        subprocess.run(["clang", "-std=c11", "-Wall", "-Werror", "-I", SOURCE.parent, "-I", self.out,
                        self.root / "probe.c", self.out / "IcelandRegistry.S", "-o", executable],
                       check=True)
        files = pack.collect(self.source)
        expected = b"".join(name.encode() + b"\0" + files[name] for name in sorted(files))
        self.assertEqual(subprocess.check_output([executable]), expected)


if __name__ == "__main__":
    unittest.main()
