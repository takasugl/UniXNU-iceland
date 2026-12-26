#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise a signed deployment with isolated temporary files and real loader C.
No block device, network access, shell, or code execution from the images.
"""

import argparse
import ctypes as ct
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import test_maint as h

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import iceland_center as c
from iceland_layout import require


def mock_loader(root, doc, sim):
    # Change only the two build-time fixture constants in the host shim.
    template = (HERE / "host_maint.c").read_text()
    source = template.replace("#define MAINT_KIT_SIZE 5301", "#define MAINT_KIT_SIZE " + str(doc["size"]))
    source = source.replace("[0 ... 31] = 0x42", ",".join(str(b) for b in bytes.fromhex(c.SOURCE)))
    require("5301" not in source and "[0 ... 31]" not in source, "host shim changed")
    wrapper, lib = root / "host.c", root / "test-loader.so"
    wrapper.write_text(source)
    subprocess.run(
        [
            "cc",
            "-std=c11",
            "-O2",
            "-shared",
            "-fPIC",
            "-I",
            HERE,
            "-DMAINT_REPO=" + json.dumps(c.updates.REPO),
            wrapper,
            "-lz",
            *([] if sys.platform == "darwin" else ["-lcrypto"]),
            "-o",
            lib,
        ],
        check=True,
    )
    loader = ct.CDLL(str(lib))
    loader.host_run.argtypes = [
        h.IO,
        ct.c_int,
        ct.c_int,
        ct.c_int,
        ct.c_char_p,
        ct.c_char_p,
        ct.c_char_p,
        ct.c_ulong,
    ]
    header = (sim / "root-header.bin").read_bytes()
    violations, writes = [], []
    with (sim / "reserved.img").open("r+b", buffering=0) as backing:
        fd = backing.fileno()

        def transfer(write, lba, count, buf):
            address = (lba - h.TAIL) * h.BLOCK
            size = count * h.BLOCK
            if not write and lba == h.START and count == 1:
                ct.memmove(buf, header, size)
                return count
            if address < 0 or size > c.REGION - address or count <= 0 or count > 128:
                violations.append("range")
                return 0
            if write:
                if (address, size) != (3 * h.BLOCK, h.BLOCK) or ct.string_at(buf, size) != h.ZERO:
                    violations.append("write")
                    return 0
                writes.append(lba)
                n = os.pwrite(fd, h.ZERO, address)
                os.fsync(fd)
                return int(n == size)
            data = os.pread(fd, size, address)
            if len(data) != size:
                violations.append("read")
                return 0
            ct.memmove(buf, data, size)
            return count

        def boot(expected, *, check=False, rescue=False, consume=False):
            count = len(writes)
            result = loader.host_run(
                h.IO(transfer),
                rescue,
                check,
                0,
                bytes.fromhex(doc["kit"]),
                b"androidboot.slot_suffix=_b",
                b"",
                0,
            )
            require(
                not violations and result == expected and len(writes) == count + int(consume),
                f"unexpected loader result {result}, range violations {violations}",
            )

        yield boot


def exercise(fixture, provision, update, public_key):
    doc, _, _ = c.provision_files(provision, public_key)
    release = c.updates.verify(update, current=32, public_key=public_key)
    with tempfile.TemporaryDirectory(prefix="iceland-detached-") as work:
        root = Path(work)
        sim = root / "mock"
        sim.mkdir()
        for name, n in {**c.probe.SNAPSHOT, "boot_a.img": c.BOOT, "device.json": 4096}.items():
            (sim / name).write_bytes(c.probe.regular(fixture / name, n, exact=name != "device.json"))
        with (sim / "reserved.img").open("xb") as stream:
            stream.truncate(c.REGION)

        def protected():
            suffix = (sim / "boot_b.img").read_bytes()[c.M :]
            return [c.digest(suffix)] + [
                c.digest((sim / k).read_bytes())
                for k in sorted(c.probe.SNAPSHOT.keys() | {"boot_a.img"})
                if k != "boot_b.img"
            ]

        before = protected()
        store = c.Store(sim, public_key, armed=True)
        snap = root / "snapshot"
        receipt = store.backup(snap)
        require(receipt["mode"] == "simulation" and not receipt["current_backup"], "mock only")
        installed = store.install(provision, snap, receipt["manifest_sha256"])
        require(
            installed["ready"] and installed["boot_b_sha256"] == doc["installed"] and before == protected(),
            "unexpected boot change",
        )
        print(
            "PASS detached backup, enrollment, unchanged boot_a, GPT, root header, metadata and boot_b suffix",
            flush=True,
        )
        for boot in mock_loader(root, doc, sim):
            boot(3, rescue=True)
            boot(0)
            require(store.stage(update)["trial"], "no trial")
            boot(4, check=True)
            with (sim / "reserved.img").open("r+b", buffering=0) as f:
                target = c.SLOTS[1] + h.BLOCK
                b = os.pread(f.fileno(), 1, target)
                os.pwrite(f.fileno(), bytes([b[0] ^ 1]), target)
                boot(0)
                require(not store.inspect()["consumed"], "corruption consumed a ticket")
                os.pwrite(f.fileno(), b, target)
            boot(1, consume=True)
            boot(0)
            print(
                "PASS resident EFI selection, corruption rejection, one trial, subsequent embedded fallback",
                flush=True,
            )
            confirmed = store.finish("confirm")
            require(
                confirmed["active"] == release["version"] and not confirmed["trial"], "confirmation failed"
            )
            boot(1)
            require(store.finish("rollback")["active"] == 32, "rollback failed")
            boot(0)
            print("PASS explicit confirmation, second launch and rollback", flush=True)
        now = root / "installed-backup"
        ticket = store.backup(now)
        store.restore_loader(now, ticket["manifest_sha256"])
        require(
            before == protected() and c.digest((sim / "boot_b.img").read_bytes()).hex() == c.SOURCE,
            "original boot image not restored",
        )
        print(
            "PASS detached original loader restoration; no real firmware, kernel or UFS operations",
            flush=True,
        )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for k in ("fixture", "provision", "update", "public_key"):
        ap.add_argument(k, type=Path)
    exercise(**vars(ap.parse_args()))
