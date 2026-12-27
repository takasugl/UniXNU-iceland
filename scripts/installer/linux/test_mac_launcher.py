# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline only. The native test entry feeds a scripted transport, never USB."""
import json
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import mac_launcher as mac
    from . import start
else:
    import mac_launcher as mac
    import start


SERIAL = "test-tablet"
USB = "usb:1-1.1"
ABL = f"{SERIAL} fastboot {USB}\n"
RAM = f"???????? fastboot {USB}\n"
VERSION = "U-Boot 2026.10-rc5"
CONSOLE = f"""(bootloader) Model: OnePlus Pad 3 Pro OPD2513
(bootloader) ABL boot mode: normal (oplusboot.mode=normal)
(bootloader) {start.MARKER}
(bootloader) === fastboot 1: starting U-Boot fastboot over USB ===
"""
ACK = "Sending 'boot.img' (636 KB)  OKAY [0.1s]\nBooting    OKAY [0.3s]\n"
FILES = {start.LOADER: b"synthetic loader", start.KIT: b"synthetic kit"}
PIN = start.sha(b"synthetic manifest")
REPORT = dict(device="OPD2513", status="offline-verified", manifest_sha256=PIN,
              digest_pinned=True, first_install=False, loader_version=VERSION,
              images={k: start.sha(v) for k, v in FILES.items()})

# This entry exists only in the test build. Link, stage and verify the same bytes,
# then compare every argument and timeout with an independent transcript.
HARNESS = r"""
#define main checkedMain
#import "mac_launcher.m"
#undef main
int main(int argc, const char *argv[]) {
    if (argc > 1) return checkedMain(argc, argv);
    @autoreleasepool {
        NSString *root = NSFileManager.defaultManager.currentDirectoryPath;
        NSData *data = [NSFileHandle.fileHandleWithStandardInput readDataToEndOfFile];
        NSArray *rows = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        __block NSUInteger index = 0;
        @try {
            stage(root);
            if ([rows.firstObject isEqual:@"self-test"]) {
                NSString *text = runTool(root, @[@"self-test"], 2);
                return [text isEqual:@"synthetic output\n"] ? 0 : 13;
            }
            sendRAM(root, ^NSString *(NSArray *args, int timeout) {
                if (index >= rows.count) exit(10);
                NSArray *row = rows[index++];
                NSMutableArray *expected = [row[0] mutableCopy];
                if ([expected containsObject:@"boot"])
                    expected[3] = [root stringByAppendingPathComponent:expected[3]];
                if (![args isEqual:expected] || timeout != [row[1] intValue]) exit(11);
                if (row.count == 4) {
                    NSString *path = [root stringByAppendingPathComponent:row[3]];
                    NSMutableData *blob = [NSMutableData dataWithContentsOfFile:path];
                    ((uint8_t *)blob.mutableBytes)[0] ^= 1;
                    if (![blob writeToFile:path atomically:YES] || chmod(path.fileSystemRepresentation, 0400))
                        exit(14);
                }
                return row[2];
            }, ^{});
            return (index == rows.count) ? 0 : 12;
        } @catch (NSException *e) {
            printf("%lu\n", (unsigned long)index);
            return 1;
        }
    }
}
"""


class Policy(unittest.TestCase):
    def test_independent_pins_and_readonly_required(self):
        for change in ({"first_install": True}, {"volume_offline": True}, {"status": "unknown"},
                       {"digest_pinned": False}, {"manifest_sha256": "a" * 64},
                       {"images": {}}, {"device": "another"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                mac.validate(FILES, dict(REPORT, **change), PIN)
        for pin in ("", None, "X" * 64):
            with self.assertRaises(ValueError):
                mac.validate(FILES, REPORT, pin)


@unittest.skipUnless((platform.system(), platform.machine()) == ("Darwin", "arm64"),
                     "requires Apple Silicon and macOS build tools")
class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.tool = cls.root / "fixture"
        stub = r"""
        #include <stdio.h>
        #include <string.h>
        int main(int argc, char *argv[]) {
            if (argc != 2 || strcmp(argv[1], "self-test")) return 72;
            fprintf(stderr, "synthetic output\n");
            return 0;
        }
        """
        subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-o", cls.tool],
                       input=stub, text=True, check=True)
        cls.tool_pin = start.sha(cls.tool.read_bytes())
        cls.app = cls.root / "Iceland"
        cls.harness = cls.root / "Test"
        source = cls.root / "fixture.m"
        source.write_text(HARNESS.replace('"mac_launcher.m"', json.dumps(str(mac.SOURCE))))
        with patch.object(start, "check", return_value=(FILES, REPORT)) as check:
            mac.build(cls.root, PIN, cls.tool, cls.tool_pin, cls.app)
            check.assert_called_once_with(cls.root, PIN, first_install=False)
            with patch.object(mac, "SOURCE", source):
                mac.build(cls.root, PIN, cls.tool, cls.tool_pin, cls.harness)

    def test_native_offline_check_and_cli(self):
        self.assertEqual(self.app.stat().st_mode & 0o777, 0o700)
        result = subprocess.check_output([self.app, "--check"], text=True, timeout=5)
        for phrase in ("OPD2513", "只读", "不能首装", "请勿分发", PIN):
            self.assertIn(phrase, result)
        for arg in ("--boot", "--first-install", "--check=0"):
            self.assertNotEqual(subprocess.run([self.app, arg], timeout=5, capture_output=True).returncode, 0)

    def test_bad_tool_or_existing_output(self):
        with patch.object(start, "check", return_value=(FILES, REPORT)):
            with self.assertRaises(ValueError):
                mac.build(self.root, PIN, self.tool, "0" * 64, self.root / "bad")
            with self.assertRaises((ValueError, FileExistsError)):
                mac.build(self.root, PIN, self.tool, self.tool_pin, self.app)
        self.assertFalse((self.root / "bad").exists())

    def script(self, rows, failure=None, changed=None):
        with tempfile.TemporaryDirectory(dir=self.root) as folder:
            result = subprocess.run([self.harness], cwd=folder, input=json.dumps(rows),
                                    text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, int(failure is not None), result.stderr)
            if failure is not None:
                self.assertEqual(result.stdout.strip(), str(failure))
            for name, content in FILES.items():
                path = Path(folder) / name
                if name == changed:
                    content = bytes([content[0] ^ 1]) + content[1:]
                self.assertEqual(path.read_bytes(), content)
                self.assertEqual(path.stat().st_mode & 0o777, 0o400)

    def transcript(self):
        def discover(dev):
            return [["devices", "-l"], 10, dev]
        return [
            discover(ABL),
            *[[["-s", SERIAL, "getvar", k], 10, f"{k}: {v}\n"]
              for k, v in dict(start.NATIVE, serialno=SERIAL).items()],
            discover(ABL),
            [["-s", SERIAL, "boot", start.LOADER], 120, ACK],
            discover(""), discover(ABL), discover(RAM),
            [["-s", USB, "getvar", "version-bootloader"], 10, f"version-bootloader: {VERSION}\n"],
            [["-s", USB, "oem", "console"], 10, CONSOLE],
            discover(RAM),
            [["-s", USB, "boot", start.KIT], 120, ACK],
        ]

    def test_accepted_and_timeout(self):
        rows = self.transcript()
        self.script(rows)
        timeout = rows[:-7] + [rows[-7]] * 60
        self.script(timeout, len(timeout))

    def test_embedded_fixture_process_and_changed_image(self):
        self.script(["self-test"])
        for index, name in ((-9, start.LOADER), (-2, start.KIT)):
            rows = self.transcript()
            rows[index].append(name)
            self.script(rows, len(rows) + index + 1, changed=name)

    def test_refuse_before_unsafe_transfer(self):
        for key in (*start.NATIVE, "serialno"):
            rows = self.transcript()
            index = next(i for i, row in enumerate(rows) if row[0][-1] == key)
            rows[index][2] = f"{key}: bad\n"
            with self.subTest(key=key):
                self.script(rows, index + 1)
        for index, reply in (
            (0, ABL + ABL), (0, ABL.replace(SERIAL, "-other")), (0, ABL + "FAILED\n"),
            (-9, ABL.replace(SERIAL, "other")), (-8, ACK + ACK), (-8, "Booting OKAY\n"),
            (-5, RAM.replace(USB, "usb:3")), (-5, RAM.replace("?", "x")),
            (-4, "version-bootloader: different\n"), (-3, CONSOLE + CONSOLE),
            (-3, CONSOLE.replace("normal (", "recovery (")), (-3, CONSOLE.replace("OPD2513", "old")),
            (-2, RAM.replace("?", "??")), (-1, ACK + "\nfastboot: error: failure\n"),
        ):
            rows = self.transcript()
            rows[index][2] = reply
            with self.subTest(index=index, reply=reply):
                self.script(rows, index % len(rows) + 1)


if __name__ == "__main__":
    unittest.main()
