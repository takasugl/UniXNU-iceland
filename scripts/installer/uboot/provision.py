#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Generate a local signed OPD2513 installation set. This does not deploy it."""

import argparse
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import iceland_center as c
import iceland_update as u


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kit", type=Path)
    p.add_argument("--base", type=Path, required=True)
    p.add_argument("paired", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--public-key", type=Path, required=True)
    args = p.parse_args()
    c.require(not args.destination.exists(), "output exists")
    os.umask(0o077)
    base = c.probe.regular(args.base, c.BOOT)
    boot = c.probe.regular(args.paired, c.BOOT)
    kit = c.probe.regular(args.kit, 192 * c.M, exact=False)
    prefix = boot[: c.M]
    c.require(c.digest(base).hex() == c.SOURCE and boot[c.M :] == base[c.M :], "wrong pairing")
    k = args.key.lstat()
    c.require(
        stat.S_ISREG(k.st_mode) and k.st_uid == os.geteuid() and not k.st_mode & 0o077, "key permissions"
    )
    raw, _ = c.probe._inflate(prefix[c.BLOCK :], 8 * c.M)
    c.require(
        all(
            k in raw
            for k in [
                b"ice_next",
                b"ice_rescue",
                b"iceland_chain",
                b"OPD2513_MAINT02",
                c.digest(kit),
                c.digest(base),
            ]
        ),
        "wrong maintenance binding",
    )
    meta = dict(
        schema="ICEMNT02",
        model="OPD2513",
        base=c.SOURCE,
        size=len(kit),
        kit=c.digest(kit).hex(),
        loader=c.digest(prefix).hex(),
        installed=c.digest(boot).hex(),
    )
    c.probe.KNOWN_IMAGES[meta["installed"]] = "plus32-gmem-maintenance"
    c.probe.inspect_boot(boot)
    with tempfile.TemporaryDirectory(dir=args.destination.parent) as temp:
        d = Path(temp) / "provision"
        d.mkdir()
        (d / "manifest.json").write_text(json.dumps(meta, sort_keys=True) + "\n")
        (d / "manifest.sig").write_bytes(
            u._openssl("pkeyutl", "-sign", "-rawin", "-inkey", args.key, "-in", d / "manifest.json")
        )
        (d / "loader.bin").write_bytes(prefix)
        (d / "linux-efi-kit.img").write_bytes(kit)
        c.require(c.provision_files(d, args.public_key)[0] == meta, "failed deployment verification")
        d.rename(args.destination)
    print("Verified deployment", meta["installed"])


if __name__ == "__main__":
    main()
