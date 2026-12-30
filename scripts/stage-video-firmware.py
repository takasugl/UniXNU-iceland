#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Stage the machine-local OPD2513 Iris VPU 4.0 firmware in the boot addon.

The firmware is proprietary and must be extracted from the owner's stock
OPD2513 vendor partition. It is never stored in this repository.
"""

import hashlib
import json
import os
from pathlib import Path
import sys


FIRMWARE_NAME = "vpu40_2v.mbn"
CARVEOUT_BYTES = 8 * 1024 * 1024
MIN_BYTES = 64 * 1024


def fail(message):
    raise SystemExit("stage-video-firmware: " + message)


def source_candidates():
    repo = Path(__file__).resolve().parents[1]
    override = os.environ.get("ICELAND_VIDEO_FW_DIR")
    if override:
        return [Path(override).expanduser()]
    return [
        repo / "inputs" / "video-fw",
        repo.parent.parent / "inputs" / "video-fw",
        repo / ".cache" / "firmware",
    ]


def main():
    if len(sys.argv) != 2:
        fail("usage: stage-video-firmware.py <output-dir>")
    output = Path(sys.argv[1]).resolve()
    candidates = source_candidates()
    source = next((folder / FIRMWARE_NAME for folder in candidates
                   if (folder / FIRMWARE_NAME).is_file()), None)
    if source is None:
        fail("missing %s; extract it from the tablet's /vendor/firmware and set "
             "ICELAND_VIDEO_FW_DIR (never commit it)" % FIRMWARE_NAME)

    data = source.read_bytes()
    if not MIN_BYTES <= len(data) <= CARVEOUT_BYTES:
        fail("%s is %d bytes (expected %d..%d)" %
             (source, len(data), MIN_BYTES, CARVEOUT_BYTES))
    if data[:6] != b"\x7fELF\x01\x01":
        fail("%s is not a 32-bit little-endian ELF firmware" % source)

    staging = output / "firmware"
    staging.mkdir(parents=True, exist_ok=True)
    (staging / FIRMWARE_NAME).write_bytes(data)
    report = {
        "component": "video-firmware",
        "source": str(source),
        "firmware_prefix": "firmware",
        "directory": "firmware",
        "files": [{
            "name": FIRMWARE_NAME,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }],
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print("stage-video-firmware: staged %s (%d bytes)" % (FIRMWARE_NAME, len(data)))


if __name__ == "__main__":
    main()
