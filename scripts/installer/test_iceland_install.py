# SPDX-License-Identifier: BSD-2-Clause-Patent
"""An end-to-end file rehearsal. Never opens block devices. Synthetic boot + APFS fixtures."""

import gzip
from contextlib import nullcontext
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import iceland_transaction as tx
import iceland_apple as apple
import iceland_account as account
import iceland_local as local
import iceland_online as online
import iceland_clean as clean
import iceland_firstboot as boot
import iceland_media as media
import iceland_probe as probe
import iceland_sign
import iceland_rebuild as rebuild
import components_export
from test_iceland_rebuild import synthetic_parts, split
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
        self.rehearse(False)

    def test_signed_tablet_install_and_reopen(self):
        self.rehearse(True)

    def rehearse(self, direct):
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
        if direct:
            # This scaled 2 MiB fixture cannot hold a production FAT. Its signed
            # streams still go through the original board and disk verification.
            parts = synthetic_parts()
            parts.update({'loader.gz': gzip.compress(binary, mtime=0), 'resident.img': f.kit,
                          'kernel.macho': fixture.kernel, 'scratch-data.img': base})
            args = split(f.root, 'first', parts)
            self.enterContext(patch.object(rebuild, 'LOCAL', f.root / 'private'))
            self.enterContext(patch.object(rebuild.link, 'prelink', return_value=fixture.kernel))
            self.enterContext(patch.object(rebuild.esp, 'pack', return_value=packed))
            components_export.export(**args, key=f.key)
            self.assertEqual({p.name for p in args['out'].iterdir()}, rebuild.DESCRIPTORS | {'unixnu.toml'})
            private = f.root / 'reconstructed'
            components_export.reconstruct(kind='first', key=f.pub, source=args['out'],
                                          local=args['local'], out=private)
            self.assertEqual((private / 'template.bin').read_bytes(), f.t)
            self.assertEqual((private / 'resident.img').read_bytes(), f.kit)
        else:
            self.verify_on_mac(f)
        changes, present, profile = clean.build(base, clean.root_header(), seed(2))
        if not direct:
            (f.out / "metadata.bin").write_bytes(changes)
            (f.out / "present.bin").write_bytes(present)
            (f.out / "personal.sha256").write_bytes(media.personal_digest(profile))
        work = f.root / "work" if direct else f.out
        work.mkdir(exist_ok=True)
        real = os.environ.get("ICELAND_TEST_LOCAL_ROOT")
        if real:
            # Only a private, verified, ordinary read-only source is accepted.
            import shutil, stat

            source = Path(real)
            self.assertTrue(stat.S_ISREG(source.lstat().st_mode))
            self.assertEqual(source.stat().st_size, media.ROOT_SIZE)
            shutil.copyfile(source, work / "ROOT.img")
        else:
            root = clean.root_header() + bytes(BLOCK)
            self.enterContext(patch.multiple(media, ROOT_SIZE=len(root), ROOT_SHA=probe.digest(root)))
            (work / "ROOT.img").write_bytes(root)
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
        if direct:
            copy = self.tablet_install(f, work, disk, identity, changes, present)
        else:
            package = media.verify(f.out, f.pub, identity, lambda s: None)
            self.assertEqual(package.target.report["seed_id"], sid)
            tables = tx.gpt.prepare(*disk.pair, **tx.GEOMETRY)
            saved = tx.Saved(tables, identity, identity["boot_table"], package.identity)
            saved.write(f.root)
            copy = tx.load_backup(f.root, identity, saved.token())
            tx.install(
                disk, copy, package, lambda s: None, backup_token=saved.token(),
                erase_android=True, change_boot_a=True,
            )
        self.assertEqual(tx.gpt.state(copy.tables, disk.read, **tx.GEOMETRY), "converted")
        self.assertEqual(disk.read(tx.DATA, clean.META_BYTES), changes)
        self.assertEqual(disk.read(tx.ROOT, BLOCK), clean.root_header())
        self.assertEqual(disk.read(tx.PENDING, BLOCK), bytes(BLOCK))
        ident = disk.read(tx.TAIL + tx.center.PERSONAL, BLOCK)
        self.assertTrue(tx.center.valid_personal(ident))
        self.assertFalse(tx.center.valid_personal(ident[:-1] + bytes([ident[-1] ^ 1])))
        self.assertFalse(tx.center.valid_personal(tx.center.pack(b"ICEADT01")))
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
                (tx.center.PERSONAL, BLOCK),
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

    def tablet_install(self, f, work, disk, identity, changes, present):
        # Real signature verification, GPT, local backup, SHNGROOT + Data and
        # boot assembly. Only hardware, network and account creation are mocked.
        identity.update(boot_session="test", boot_environment="uboot-ram")
        disk.identity = identity
        disk.exclusive = nullcontext
        model = dict(fresh=True, unlocked=True, resume=False, mirror=True, session="test",
                     layout=tx.gpt.measure(*disk.pair, **tx.GEOMETRY)[1],
                     disk=probe.digest(b"".join(disk.pair)), boot_table=identity["boot_table"])
        notices = []
        zeroes = []

        allowed = local.Linux.ERASABLE
        disk.zero = lambda off, n, cb: zeroes.append((off, n)) if (off, n) in allowed else self.fail("unexpected erase")

        def fake(obj, key, value):
            return self.enterContext(patch.object(obj, key, return_value=value))

        def discover():
            pair = tx.gpt.read_pair(disk.read, **tx.GEOMETRY)
            return {**identity, **disk.android}, {}, pair, model["resume"]

        fake(local, "Linux", disk)
        fake(local.fresh, "armed", True)
        fake(local.fresh, "inspect", model)
        fake(local.fresh, "inventory", None).side_effect = discover
        enabled = fake(online, "available", False)
        fake(online.wifi, "status", "192.0.2.10")
        for module in (local, account, apple):
            fake(module, "preflight", None)
        probe_apple = fake(apple, "check_source", None)
        download = fake(apple, "prepare", work / "ROOT.img")
        make = fake(account, "prepare", (changes, present))
        fake(local, "workspace", nullcontext(work))
        read = media.update._source
        calls = []

        def fetch(repo, kind, directory, name, limit, exact=None):
            if directory is not None:
                return read(repo, kind, directory, name, limit, exact)
            self.assertIsNone(directory)
            self.assertEqual(repo, media.update.REPO)
            self.assertIn(name, rebuild.DESCRIPTORS | {'unixnu.toml'})
            calls.append((kind, name))
            return read(repo, kind, f.root / 'candidate', name, limit, exact)

        fake(media.update, "_source", None).side_effect = fetch
        def attempt(confirm=None):
            return online.process(model, f.pub, notices.append, username="exampleuser", password="examplepass",
                                  region="zh_CN", confirm=confirm)

        with self.assertRaisesRegex(ValueError, "完整版"):
            attempt()
        self.assertFalse(calls)
        enabled.return_value = True
        probe_apple.side_effect = ValueError("not available")
        with self.assertRaisesRegex(ValueError, "not available"):
            attempt()
        probe_apple.side_effect = None
        review = attempt()
        self.assertEqual(review["layout"], model["layout"])
        with self.assertRaises(ValueError):
            attempt(dict(review, layout={}))
        with self.assertRaises(ValueError):
            attempt(dict(review, identity="0" * 64))
        with self.assertRaises(ValueError):
            attempt(dict(review, mirror=False))
        self.assertFalse(zeroes)
        make.assert_not_called()
        download.assert_not_called()
        download.side_effect = ValueError("no connection")
        with self.assertRaisesRegex(ValueError, "no connection"):
            attempt(review)
        self.assertTrue(zeroes)
        for key in tx.BOTH:
            self.assertEqual(disk.android[key], identity[key])
        saved = local.read_backup(disk, identity)
        self.assertEqual(disk.read(tx.PENDING, BLOCK), saved.marker())
        model.update(resume=True, local_resume=True, layout=None, disk=probe.digest(b"".join(discover()[2])))
        identity.update(local_resume=True)
        download.side_effect = None
        review = attempt()
        self.assertEqual(review["layout"], tx.gpt.validate(saved.tables))
        make.side_effect = ValueError("exampleuser examplepass")
        with self.assertRaisesRegex(ValueError, "创建本地管理员失败") as error:
            attempt(review)
        make.side_effect = None
        attempt(attempt())
        self.assertEqual(zeroes, [*local.ERASE, local.META, (local.CACHE, local.CACHE_BYTES)])
        self.assertEqual(local.read_backup(disk, identity).token(), saved.token())
        self.assertIn(("first-" + saved.package, "manifest.json"), calls)
        for secret in ("examplepass", "exampleuser"):
            self.assertNotIn(secret, repr((review, notices, calls, saved.manifest(), str(error.exception))))
        return saved
