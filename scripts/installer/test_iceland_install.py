# SPDX-License-Identifier: BSD-2-Clause-Patent
"""An end-to-end file rehearsal. Never opens block devices. Synthetic boot + APFS fixtures."""

import gzip
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import iceland_transaction as tx
import iceland_clean as clean
import iceland_firstboot as boot
import iceland_media as media
import iceland_probe as probe
import iceland_sign
from iceland_layout import BLOCK
import test_iceland_origin as origin
from test_iceland_clean import seed
from test_iceland_transaction import Disk
from test_start import cpio, images
from linux import install, start


class FileDisk(Disk):
    """A new sparse file. No switch for supplying an existing disk path."""

    def __init__(self, folder):
        self.fd = os.open(folder / "mock-lun", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.ftruncate(self.fd, tx.gpt.DISK_BYTES)
        super().__init__()

    def write(self, offset, data):
        return os.pwrite(self.fd, data, offset)

    def read(self, offset, n):
        return os.pread(self.fd, n, offset)


class Installation(unittest.TestCase):
    def verify_on_mac(self, f):
        # Ordinary local files and ephemeral signing key, no platform tools or privileges.
        kit = f.root / "mac-assistant"
        kit.mkdir()
        ram = kit / "ram"
        ram.mkdir()
        entries = dict(f.entries)
        entries[start.FIRST] = b"OPD2513-stock-v1"
        archive = subprocess.check_output(["lz4", "-q", "-l", "-c"], input=cpio(entries))
        files = images(archive, first=True)
        checks = start.describe(files, resident=False)
        raw = json.dumps(checks).encode()
        for name, content in files.items():
            (ram / name).write_bytes(content)
        (ram / "manifest.json").write_bytes(raw)
        (ram / "SHA256SUMS").write_text("".join(f"{start.sha(v)}  {k}\n" for k, v in files.items()))
        with self.assertRaisesRegex(ValueError, "缺少配套"):
            install.inventory(kit, start.sha(raw), kit)
        f.out.rename(kit / "board")
        f.out = kit / "board"
        key, report = install.inventory(kit, start.sha(raw), kit)
        self.assertEqual(key.read_bytes(), f.pub.read_bytes())
        self.assertTrue(report["first_install"] and report["digest_pinned"])
        with self.assertRaises(ValueError):
            install.inventory(kit, "0" * 64, kit)

    def test_signed_install_and_reopen(self):
        f = origin.OriginTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        base = seed(1)
        fixture = f.f
        sid = clean._unpack(base)[0]
        fixture.kernel = fixture.kernel.replace(bytes.fromhex(fixture.sid), bytes.fromhex(sid))
        fixture.seed = base
        fixture.pins.update(seed_sha256=probe.digest(base), kernel_sha256=probe.digest(fixture.kernel))
        loader, packed = fixture.parts()
        binary = gzip.decompress(loader).replace(
            b"ice_first_kit_size=4096", f"ice_first_kit_size={len(f.kit)}".encode()
        )
        f.t = boot.export_template(gzip.compress(binary, mtime=0), packed, **fixture.pins)
        f.template.write_bytes(f.t)
        f.sign()
        self.verify_on_mac(f)
        changes, present, profile = clean.build(base, clean.root_header(), seed(2))
        (f.out / "metadata.bin").write_bytes(changes)
        (f.out / "present.bin").write_bytes(present)
        (f.out / "personal.sha256").write_bytes(media.personal_digest(profile))
        real = os.environ.get("ICELAND_TEST_LOCAL_ROOT")
        if real:
            # Only a private, verified, ordinary read-only source is accepted.
            import shutil, stat

            source = Path(real)
            self.assertTrue(stat.S_ISREG(source.lstat().st_mode))
            self.assertEqual(source.stat().st_size, media.ROOT_SIZE)
            shutil.copyfile(source, f.out / "ROOT.img")
        else:
            root = clean.root_header() + bytes(BLOCK)
            self.enterContext(patch.multiple(media, ROOT_SIZE=len(root), ROOT_SHA=probe.digest(root)))
            (f.out / "ROOT.img").write_bytes(root)
        disk = FileDisk(f.root)
        self.addCleanup(os.close, disk.fd)
        disk.android = {"boot_a": fixture.a, "boot_b": fixture.b}
        identity = dict(
            disk.android, slot="b", successful=True, unlocked=True, boot_table=probe.digest(b"fixture")
        )
        self.enterContext(
            patch.multiple(probe, BOOT_BYTES=len(fixture.a), ANDROID_SHA256=probe.digest(fixture.b))
        )
        self.enterContext(patch.dict(probe.SNAPSHOT, {"boot_b.img": len(fixture.b)}))
        self.enterContext(patch.object(tx.center, "BOOT", len(fixture.b)))
        package = media.verify(f.out, f.pub, identity, lambda s: None)
        self.assertEqual(package.target.report["seed_id"], sid)
        tables = tx.gpt.prepare(*disk.pair, **tx.GEOMETRY)
        saved = tx.Saved(tables, identity, identity["boot_table"], package.identity)
        saved.write(f.root)
        copy = tx.load_backup(f.root, identity, saved.token())
        tx.install(
            disk,
            copy,
            package,
            lambda s: None,
            backup_token=saved.token(),
            erase_android=True,
            change_boot_a=True,
        )
        self.assertEqual(tx.gpt.state(copy.tables, disk.read, **tx.GEOMETRY), "converted")
        self.assertEqual(disk.read(tx.DATA, clean.META_BYTES), changes)
        self.assertEqual(disk.read(tx.ROOT, BLOCK), clean.root_header())
        self.assertEqual(disk.read(tx.PENDING, BLOCK), bytes(BLOCK))
        self.assertEqual(disk.android["boot_a"], fixture.b)
        self.assertNotEqual(disk.android["boot_b"], fixture.b)
        sim = f.root / "resident"
        sim.mkdir()
        (sim / "device.json").write_text(
            json.dumps(
                dict(model="OPD2513", disk_bytes=tx.gpt.DISK_BYTES, slot="b", boot_environment="uboot-ram")
            )
        )
        for key, data in disk.android.items():
            (sim / (key + ".img")).write_bytes(data)
        for key, off in [
            ("root-header.bin", tx.ROOT),
            ("metadata.bin", tx.DATA),
            ("gpt-primary.img", 0),
            ("gpt-backup.img", tx.gpt.BACKUP_OFFSET),
        ]:
            (sim / key).write_bytes(disk.read(off, probe.SNAPSHOT[key]))
        with (sim / "reserved.img").open("xb") as out:
            out.truncate(tx.center.REGION)
            for at, n in [
                (0, 4 * BLOCK),
                (tx.center.PROOF, BLOCK),
                (tx.center.KIT, len(f.kit)),
                (tx.center.FACTORY, len(fixture.b)),
                (tx.center.RECORD, BLOCK),
            ]:
                out.seek(at)
                out.write(disk.read(tx.TAIL + at, n))
        store = tx.center.Store(simulate=sim, public_key=f.pub, armed=True)
        status = store.inspect()
        self.assertTrue(status["fresh_origin"] and status["owned"] and status["ready"])
        self.assertEqual(status["data_seed_id"], profile["seed_identity"])
        direct = f.root / "next.img"
        direct.write_bytes(origin.direct_boot(packed))
        update = f.root / "next"
        iceland_sign.sign(image=direct, key=f.key, version=38, out=update)
        result = store.stage(update)
        self.assertTrue(result["trial"])
        self.assertEqual(result["alternate"], 38)
        self.assertFalse(store.finish("cancel")["trial"])
        self.assertEqual((sim / "metadata.bin").read_bytes(), changes)
        self.assertEqual((sim / "boot_a.img").read_bytes(), fixture.b)
