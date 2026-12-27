# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic RAM bundles. Every Fastboot invocation is intercepted."""

import gzip
import io
import json
import os
import stat
import struct
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from linux import apfs_tools, make_ram, make_rootfs, start

SERIAL = "example-device"
USB = "usb:1-2.1"
ABL = f"{SERIAL} fastboot {USB}\n"
RAM = f"???????????? fastboot {USB}\n"
VERSION = "U-Boot 2026.10-rc5"
CONSOLE = f"""(bootloader) Model: OnePlus Pad 3 Pro OPD2513
(bootloader) ABL boot mode: normal (oplusboot.mode=normal)
(bootloader) {start.MARKER}
(bootloader) === fastboot 1: starting U-Boot fastboot over USB ===
OKAY [ 0.001s]
"""


def cpio(files):
    raw = bytearray()
    for i, (name, data) in enumerate([*files.items(), ("TRAILER!!!", b"")]):
        name = name.encode() + b"\0"
        mode = stat.S_IFLNK if name == b"init\0" else stat.S_IFREG | 0o755
        fields = [i, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
        raw += b"070701" + "".join(f"{n:08x}" for n in fields).encode() + name
        raw += bytes(-len(raw) % 4)
        raw += data
        raw += bytes(-len(raw) % 4)
    return bytes(raw)


def images(ram, *, first=False, suffix=None, base=b""):
    if suffix is None:
        suffix = b" gpt" if first else b""
    args = b"${kit_bootargs} ${abl_slot_arg}" + (b" ${abl_unlock_arg}" if first else b"") + suffix
    loader = gzip.compress(
        b"\0".join(
            (
                VERSION.encode(),
                f"bootcmd=echo {start.MARKER}; run fastboot_loop".encode(),
                b"ice.abl_slot=a",
                b"ice.abl_slot=b",
                b"fastboot_android=setenv bootargs " + args + b"; bootefi",
                b"ice.abl_unlocked=1" if first else b"",
                b"kit_bootargs=rdinit=/rescue/mainline-init" + base,
                b"",
            )
        )
    )
    header = struct.pack("<8s9I", b"ANDROID!", len(loader), 0, 0, 1584, 0, 0, 0, 0, 4)
    first = header.ljust(4096, b"\0") + loader + bytes(-len(loader) % 4096)
    kernel = b"MZ" + bytes(54) + b"ARM\x64" + bytes(4)
    dtb = b"OnePlus Pad 3 Pro (OPD2513)\0oneplus,iceland-cn\0qcom,kaanapali\0"
    dtb = struct.pack(">II", 0xD00DFEED, len(dtb) + 8) + dtb
    second = bytearray(4096)
    struct.pack_into(
        "<8s9I",
        second,
        0,
        b"ANDROID!",
        len(kernel),
        0x80080000,
        len(ram),
        0x81000000,
        0,
        0,
        0x80000100,
        4096,
        2,
    )
    second[48:61] = b"opd2513-maint"
    struct.pack_into("<IQIIQ", second, 1632, 0, 0, 1660, len(dtb), 0x81F00000)
    for item in (kernel, ram, dtb):
        second.extend(item + bytes(-len(item) % 4096))
    return {start.LOADER: first, start.KIT: bytes(second)}


class DependencyTests(unittest.TestCase):
    def test_offline_init_protects_luns_and_stops_before_ui(self):
        # Exercise only the real decision block. Neither the device loop nor
        # tablet.py is reachable. A regular file stands in for the framebuffer.
        source = (make_rootfs.HERE / 'init').read_text()
        gate = source.split('protect() {', 1)[1].split('\n}', 1)[1].split('cd /opt/iceland', 1)[0]
        self.assertNotIn('blockdev', gate)
        self.assertNotIn('python3', gate)
        gate = gate.replace('/etc/iceland/', './').replace('/opt/iceland/tablet.py', './tablet.py')
        gate = gate.replace('-c /dev/fb0', '-f ./tablet.py')
        script = 'protect() { echo "$1"; }\nhold() { echo stopped; exit 0; }\n' + gate + '\necho ui'
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'tablet.py').write_text('fixture')
            def run():
                return subprocess.check_output(['/bin/sh', '-c', script], cwd=folder, text=True).splitlines()
            self.assertEqual(run(), ['all', 'ui'])
            operator = folder / 'operator-enabled'
            operator.write_bytes(b'v0.2')
            self.assertEqual(run(), ['partitions', 'ui'])
            marker = folder / 'volume-tools'
            marker.write_bytes(start.VOLUME_MODE)
            self.assertEqual(run(), ['all', 'stopped'])
            operator.unlink()
            self.assertEqual(run(), ['all', 'stopped'])
            marker.unlink()
            marker.symlink_to('missing')
            self.assertEqual(run(), ['all', 'stopped'])

    def test_no_network_for_incomplete_offline_cache(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(make_rootfs, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'missing cached'):
                make_rootfs.locked_packages(Path(tmp), Path(tmp), online=True, download=False)
            run.assert_not_called()

    def test_lzfse_required_only_online_and_checked_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(make_rootfs, 'run') as run, \
                patch.object(make_rootfs, 'HERE', Path(tmp)):
            p = Path(tmp)
            (p / 'ubuntu-noble.sha256').write_text('')
            (p / 'liblzfse1_1.0-1_arm64.deb').write_bytes(b'corrupt')
            make_rootfs.locked_packages(p, p, online=False, download=False)
            with self.assertRaisesRegex(RuntimeError, 'unexpected Ubuntu package'):
                make_rootfs.locked_packages(p, p, online=True, download=False)
            run.assert_not_called()

    def test_apfs_programs_must_report_the_exact_pinned_version(self):
        for name in ('mkapfs', 'apfsck'):
            for code, version in [(1, '1bd1c1c2'), (0, 'unknown git commit id'), (0, '1bd1c1c2-dirty')]:
                result = subprocess.CompletedProcess([], code, f'{name} {version}\n'.encode())
                with self.assertRaises(ValueError):
                    apfs_tools.check_version(name, result)
            apfs_tools.check_version(name, subprocess.CompletedProcess([], 0, f'{name} 1bd1c1c2\n'.encode()))


class StartTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.devices = [ABL, ABL, "", ABL, RAM, RAM]
        self.native = dict(start.NATIVE, serialno=SERIAL)
        self.console = CONSOLE
        self.version = VERSION
        self.ack = "Sending 'boot.img' (636 KB)  OKAY [ 0.1s]\nBooting    OKAY [ 0.1s]\n"
        self.sent = []
        self.archive = {
            "init": b"rescue/mainline-init",
            "rescue/mainline-init": b"example",
            "opt/iceland/tablet.py": b"example",
            "etc/iceland/update.pub": b"example",
            "opt/UniXNU/scripts/dual_sys/gpt.py": b"example",
            "opt/UniXNU/drivers/DarwinBoot/Test/packed_ramdisk.py": b"example",
        }
        for module in (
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
        ):
            self.archive[f"opt/iceland/iceland_{module}.py"] = b"example"
        self.runner = self.enterContext(patch.object(start.sp, "run", side_effect=self.fake))
        self.enterContext(patch.object(start.time, "sleep"))
        self.enterContext(patch.object(start, "_inflate", side_effect=lambda data: self.raw))
        self.build()

    def build(self, *, first=False, legacy=False, volume=False):
        if first and not volume:
            self.archive[start.OPERATOR] = b"v0.2"
            self.archive[start.FIRST] = b"OPD2513-stock-v1"
        for name in make_rootfs.INSTALL_MODULES:
            key = "opt/iceland/" + name + ".py"
            if legacy:
                self.archive.pop(key, None)
            else:
                self.archive[key] = b"example"
        self.raw = cpio(self.archive)
        ram = b"\x02\x21\x4c\x18mock"
        self.files = images(ram, first=first)
        self.manifest = start.describe(self.files, resident=False, legacy=legacy)
        if legacy:
            self.files.update({start.RAMDISK: ram, start.LEGACY: b"old loader"})
            self.manifest.pop("first_install")
            self.manifest.pop("resident")
            self.manifest["sha256"] = {k: start.sha(v) for k, v in self.files.items()}
        for key, value in self.files.items():
            (self.root / key).write_bytes(value)
        (self.root / "SHA256SUMS").write_text(
            "".join(f"{start.sha(data)}  {name}\n" for name, data in self.files.items())
        )
        self.pin = self.save()

    def save(self):
        data = json.dumps(self.manifest).encode()
        (self.root / "manifest.json").write_bytes(data)
        return start.sha(data)

    def fake(self, command, **kwargs):
        self.assertEqual(command[0], "fastboot")
        if command[1:] == ["devices", "-l"]:
            output = self.devices.pop(0)
        else:
            self.assertEqual(command[1], "-s")
            target, op, arg = command[2:]
            if op == "getvar":
                self.assertEqual(target, USB if arg == "version-bootloader" and self.sent else SERIAL)
                value = self.version if self.sent else self.native[arg]
                output = f"{arg}: {value}\n"
            elif op == "oem":
                self.assertEqual((target, arg), (USB, "console"))
                output = self.console
            else:
                self.assertEqual(op, "boot")
                name = start.KIT if self.sent else start.LOADER
                self.assertEqual(target, USB if self.sent else SERIAL)
                self.assertEqual(Path(arg).name, name)
                self.assertNotEqual(Path(arg).parent, self.root)
                self.assertEqual(Path(arg).read_bytes(), self.files[name])
                self.sent.append(name)
                output = self.ack
        return subprocess.CompletedProcess(command, 0, output)

    def run_cli(self, *args):
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            start.main([str(self.root), *args])
        return json.loads(output.getvalue())

    def boot(self, *args):
        return self.run_cli("--boot", "--manifest-sha256", self.pin, *args)

    def test_check_only_and_two_accepted_transfers(self):
        self.assertEqual(self.run_cli()["status"], "offline-verified")
        self.runner.assert_not_called()
        report = self.boot()
        self.assertEqual(report["status"], "two-ram-transfers-accepted")
        self.assertNotIn(SERIAL, json.dumps(report))
        self.assertEqual(self.sent, [start.LOADER, start.KIT])
        for invoked in self.runner.call_args_list:
            command = invoked.args[0]
            if "boot" in command:
                self.assertFalse(Path(command[-1]).exists())

    def test_local_first_use_bundle(self):
        self.build(legacy=True)
        self.boot()
        self.assertEqual(self.sent, [start.LOADER, start.KIT])

    def test_only_first_install_requests_linux_backup_gpt_scanning(self):
        for first, suffix, base in (
            (False, b" gpt", b""),
            (False, b"", b" gpt"),
            (True, b"", b""),
            (True, b" gpt=0", b""),
            (True, b" gpt gpt", b""),
        ):
            loader = images(b"", first=first, suffix=suffix, base=base)[start.LOADER]
            with self.subTest(first=first, suffix=suffix, base=base), self.assertRaises(ValueError):
                start._loader_version(loader, first)
        self.runner.assert_not_called()

    def test_incomplete_modules_are_rejected_even_before_manifest_generation(self):
        self.assertIn("iceland_origin", make_rootfs.INSTALL_MODULES)
        for first in (False, True):
            self.build(first=first)
            for name in self.archive:
                if not name.endswith(".py"):
                    continue
                for value in (None, b""):
                    incomplete = self.archive.copy()
                    if value is None:
                        del incomplete[name]
                    else:
                        incomplete[name] = value
                    self.raw = cpio(incomplete)
                    with self.subTest(first=first, name=name, value=value), self.assertRaises(ValueError):
                        start.describe(self.files, resident=False)
        self.runner.assert_not_called()

    def test_first_install_requires_both_actual_markers_and_explicit_selection(self):
        self.build(first=True)
        self.assertTrue(self.manifest["first_install"])
        with self.assertRaises(SystemExit):
            self.boot()
        self.runner.assert_not_called()
        with self.assertRaises(ValueError):
            start.describe(self.files, resident=True)
        with self.assertRaises(ValueError):
            start.describe(images(b"\x02\x21\x4c\x18mock"), resident=False)
        self.boot("--first-install")
        self.assertEqual(self.sent, [start.LOADER, start.KIT])

    def test_portable_install_assistant(self):
        from linux import portable
        with tempfile.TemporaryDirectory() as output:
            app = Path(output) / "Iceland.command"
            with self.assertRaises(ValueError):
                portable.build(self.root, self.pin, app)
            self.build(first=True)
            with self.assertRaises(ValueError):
                portable.build(self.root, "0" * 64, app)
            portable.build(self.root, self.pin, app)
            info = portable.inspect_app(app)
            with self.assertRaises(ValueError):
                portable.launch(app, dict(info, images={}), check_only=True)
            portable.launch(app, info, check_only=True)
            with patch("builtins.input", return_value="no"):
                portable.launch(app, info)
            self.runner.assert_not_called()
            with patch("builtins.input", return_value="y"):
                portable.launch(app, info)
            self.assertEqual(self.sent, [start.LOADER, start.KIT])

    def test_incomplete_network_environment_never_marked_ready(self):
        self.archive[start.ONLINE] = b"OPD2513-online-v1"
        with self.assertRaises(ValueError):
            self.build(first=True)
        for path in start.ONLINE_FILES:
            self.archive[path] = b"fixture"
        self.build(first=True)
        self.assertIn(start.ONLINE, self.manifest["sources"])
        for path in start.ONLINE_FILES:
            with self.subTest(path=path):
                self.raw = cpio({k: v for k, v in self.archive.items() if k != path})
                with self.assertRaisesRegex(ValueError, "missing"):
                    start.describe(self.files, resident=False)
        self.runner.assert_not_called()

    def test_volume_runtime_is_optional_complete_and_isolated(self):
        self.archive[start.ONLINE] = b"OPD2513-online-v1"
        self.archive.update({path: b'fixture' for path in start.ONLINE_FILES})
        self.build(first=True)
        self.assertNotIn(start.VOLUME, self.manifest['sources'])
        self.archive[start.VOLUME] = start.VOLUME_MODE
        modules = {f'opt/iceland/iceland_{name}.py': b'example' for name in start.VOLUME_MODULES}
        pinned = {path: b'fixture' for path in start.VOLUME_PINS}
        self.archive.update(modules | pinned)
        with self.assertRaises(ValueError):
            self.build(first=True)
        fixture = {name: start.sha(data) for name, data in pinned.items()}
        with patch.object(start, 'VOLUME_PINS', fixture):
            with self.assertRaises(ValueError):  # Old dual-purpose images carried both markers.
                self.build(first=True)
            self.archive.pop(start.OPERATOR)
            self.archive[start.FIRST] = start.VOLUME_MODE
            self.build(first=True, volume=True)
            self.assertFalse(self.manifest['operator_prerequisite'])
            self.assertIn(start.VOLUME, self.manifest['sources'])
            _, result = start.check(self.root, first_install=True)
            self.assertTrue(result['volume_offline'])
            with self.assertRaisesRegex(ValueError, 'offline'):
                start._send({}, result)
            from linux import portable
            with tempfile.TemporaryDirectory() as output, redirect_stdout(io.StringIO()) as messages:
                app = Path(output) / 'Offline.command'
                portable.build(self.root, self.pin, app)
                info = portable.inspect_app(app)
                self.assertTrue(info['volume_offline'])
                with patch('builtins.input', side_effect=AssertionError), \
                        patch.object(start, '_send', side_effect=AssertionError):
                    portable.launch(app, info, check_only=True)
                    portable.launch(app, info)
                self.assertIn('离线演练', messages.getvalue())
                self.assertNotIn('现在临时启动', messages.getvalue())
            for path in [*modules, *pinned, start.VOLUME, start.ONLINE, start.FIRST]:
                with self.subTest(missing=path):
                    self.raw = cpio({k: v for k, v in self.archive.items() if k != path})
                    with self.assertRaises(ValueError):
                        start.describe(self.files, resident=False)
            for flags in ({start.OPERATOR: b'v0.2'}, {start.DIAG: b'usb'}, {start.FIRST: b'OPD2513-stock-v1'}):
                self.raw = cpio(self.archive | flags)
                with self.assertRaises(ValueError):
                    start.describe(self.files, resident=False)
            for path in [*pinned, start.VOLUME, 'opt/iceland/image/extra.py',
                         'opt/iceland-private/first/KernelCache', 'opt/provision/manifest.sig', 'opt/offline/boot.img']:
                with self.subTest(changed=path):
                    self.raw = cpio(self.archive | {path: b'changed'})
                    with self.assertRaises(ValueError):
                        start.describe(self.files, resident=False)
        self.runner.assert_not_called()

    def test_volume_tools_pins_and_modes(self):
        import iceland_volume as volume
        self.assertIn('volume_cache', start.VOLUME_MODULES)
        self.assertEqual({f'opt/iceland/{k}': v for k, v in volume.PINS.items()},
                         {k: v for k, v in start.VOLUME_PINS.items() if k.startswith('opt/iceland/image/') and k.endswith('.py')})
        for name, expected in volume.TOOLS.items():
            self.assertEqual(start.VOLUME_PINS['opt/iceland/bin/' + name], expected)
        opts = dict(first_install=True, operator=True, resident=False, usb_host_public=None,
                    apfs_tools='tools', reference='reference', volume_tools=True)
        make_rootfs.check_mode(SimpleNamespace(**opts))
        flags = make_rootfs.mode_markers(SimpleNamespace(**opts))
        self.assertEqual(flags, {start.FIRST: start.VOLUME_MODE, start.VOLUME: start.VOLUME_MODE,
                                 start.ONLINE: b'OPD2513-online-v1'})
        self.assertEqual(make_rootfs.mode_markers(SimpleNamespace(**(opts | dict(volume_tools=False)))),
                         {start.OPERATOR: b'v0.2', start.FIRST: b'OPD2513-stock-v1',
                          start.ONLINE: b'OPD2513-online-v1'})
        for change in (dict(apfs_tools=None, reference=None), dict(offline='release'), dict(local_parts='parts'),
                       dict(provision='deployment'), dict(resident=True), dict(usb_host_public='diag')):
            with self.subTest(**change), self.assertRaises(RuntimeError):
                make_rootfs.check_mode(SimpleNamespace(**(opts | change)))

    @unittest.skipUnless(os.environ.get('ICE_VOLUME_REFERENCE'), 'optional local fixed reference')
    def test_volume_source_and_license_staging(self):
        import iceland_volume as volume
        source = Path(os.environ['ICE_VOLUME_REFERENCE'])
        make_rootfs.volume_sources(self.root, source)
        self.assertEqual(volume.sources(source), volume.sources(self.root / 'opt/iceland'))
        for path, pin in start.VOLUME_PINS.items():
            if path.startswith('opt/iceland/image/'):
                self.assertEqual(start.sha((self.root / path).read_bytes()), pin)
        for name in start.VOLUME_MODULES:
            self.assertTrue((self.root / f'opt/iceland/iceland_{name}.py').is_file())
        self.runner.assert_not_called()

    def test_refuse_marker_conflicts_and_mislabeled_archives(self):
        for markers in (
            {start.FIRST: b"OPD2513-stock-v1"},
            {start.OPERATOR: b"v0.2", start.FIRST: b"wrong"},
            {start.OPERATOR: b"v0.2", start.DIAG: b"usb"},
            {start.OPERATOR: b"v0.2", start.FIRST: b"OPD2513-stock-v1"},
            {"../init": b"x"},
        ):
            self.raw = cpio({**self.archive, **markers})
            with self.assertRaises(ValueError):
                start.describe(self.files, resident=False)
        self.raw = cpio({**self.archive, start.OPERATOR: b"v0.2"})
        with self.assertRaises(SystemExit):
            self.boot()
        self.runner.assert_not_called()

    def test_untrusted_manifest_forbidden_arguments_and_destructive_commands(self):
        for args in (
            ["--boot"],
            ["--boot", "--manifest-sha256", "0" * 64],
            ["--flash"],
            ["--set-active", "a"],
            ["--reboot"],
        ):
            with self.assertRaises(SystemExit):
                self.run_cli(*args)
        for op, arg in (
            ("flash", "boot_b"),
            ("erase", "misc"),
            ("reboot", "bootloader"),
            ("set_active", "a"),
            ("oem", "other"),
            ("getvar", "all"),
        ):
            with self.assertRaises(ValueError):
                start._fastboot("-s", SERIAL, op, arg)
        self.runner.assert_not_called()

    def test_wrong_board_mode_or_malicious_manifest(self):
        original = self.manifest
        for field, value in (
            ("device", "other"),
            ("first_install", True),
            ("resident", True),
            ("persistent_writes_on_boot", True),
            ("operator_prerequisite", True),
            ("remote_login", True),
            ("gui_included", False),
            ("kit_bytes", 512),
            ("kernel_sha256", "1" * 64),
            ("dtb_sha256", "1" * 64),
        ):
            self.manifest = dict(original, **{field: value})
            self.pin = self.save()
            with self.subTest(field=field), self.assertRaises(SystemExit):
                self.boot()
        data = ('{"device":"other",' + json.dumps(original)[1:]).encode()
        (self.root / "manifest.json").write_bytes(data)
        self.pin = start.sha(data)
        with self.assertRaises(SystemExit):
            self.boot()
        self.runner.assert_not_called()

    def test_changed_image_bad_loader_or_kit_and_symlink(self):
        for name in (start.LOADER, start.KIT):
            with self.assertRaises(ValueError):
                start.describe({**self.files, name: bytes(8192)}, resident=False)
        kit = self.root / start.KIT
        kit.write_bytes(b"new")
        with self.assertRaises(SystemExit):
            self.boot()
        kit.unlink()
        kit.symlink_to(self.root / start.LOADER)
        with self.assertRaises(SystemExit):
            self.boot()
        self.runner.assert_not_called()

    def test_refuse_changed_or_ambiguous_device_and_non_abl_state(self):
        for rows in ([""], [ABL + ABL], [RAM], [ABL, ABL.replace(USB, "usb:2-1")], [ABL, RAM]):
            self.devices = rows
            with self.assertRaises(SystemExit):
                self.boot()
        for name, value in list(self.native.items()):
            self.devices = [ABL]
            self.native[name] = "unexpected"
            with self.subTest(name=name), self.assertRaises(SystemExit):
                self.boot()
            self.native[name] = value
        self.assertFalse(self.sent)

    def test_interrupted_reenumeration_never_retries(self):
        for rows in (
            [""] * 60,
            [ABL + RAM],
            [RAM.replace(USB, "usb:other")],
            [RAM, ABL],
            [RAM.replace("?", "a")],
        ):
            self.devices, self.sent = [ABL, ABL, *rows], []
            with self.assertRaises(SystemExit):
                self.boot()
            self.assertEqual(self.sent, [start.LOADER])

    def test_wrong_console_version_or_ack(self):
        for token in (start.MARKER, "OPD2513", "ABL boot mode: normal", "starting U-Boot fastboot"):
            self.devices, self.sent = [ABL, ABL, RAM], []
            self.console = CONSOLE.replace(token, "other")
            with self.assertRaises(SystemExit):
                self.boot()
            self.assertEqual(self.sent, [start.LOADER])
        self.console, self.version = CONSOLE, "U-Boot different"
        self.devices, self.sent = [ABL, ABL, RAM], []
        with self.assertRaises(SystemExit):
            self.boot()
        self.assertEqual(self.sent, [start.LOADER])
        for ack in ("Booting OKAY", self.ack + "FAILED (remote failure)", self.ack * 2):
            self.ack, self.devices, self.sent = ack, [ABL, ABL], []
            with self.assertRaises(SystemExit):
                self.boot()
            self.assertEqual(self.sent, [start.LOADER])

    def test_rootfs_modes(self):
        args = SimpleNamespace(first_install=True, operator=True, resident=False, usb_host_public=None)
        make_rootfs.check_mode(args)
        for key, value in (("operator", False), ("resident", True), ("usb_host_public", "diag")):
            with self.assertRaises(RuntimeError):
                make_rootfs.check_mode(SimpleNamespace(**{**vars(args), key: value}))
        self.assertEqual(make_ram.MARKER, start.MARKER)


if __name__ == "__main__":
    unittest.main()
