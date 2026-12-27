# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only OPD2513 capacity survey and a separate, fixed 512 GB GPT transaction.

All callbacks use absolute BYTE offsets on one exclusive, unmounted LUN0.
This module opens no devices. The installer must authenticate the board, slot B
and boot environment, check actual block geometry, back up and re-read the
four GPT files on independent storage, and obtain explicit userdata wipe
consent. It must retire the old filesystem before shrinking its partition.
This is not a filesystem resizer. Never boot Android with a stale filesystem.
Refresh and check the kernel partition view before using the new partitions.

Keep the same four files after an interruption. Only a forward resume bound
to those bytes is supported. Restoring an old table cannot recover erased data.
"""

import struct
import uuid
import zlib

from iceland_layout import (
    BLOCK,
    DISK_BLOCKS,
    GPT,
    LINUX_DATA,
    MACOS_BYTES,
    MACOS_FIRST,
    MACOS_LAST,
    USER_FIRST,
    require,
)
from dual_sys.gpt import header

DISK_BYTES = DISK_BLOCKS * BLOCK
PRIMARY_BYTES = 6 * BLOCK
BACKUP_BYTES = 5 * BLOCK
BACKUP_OFFSET = DISK_BYTES - BACKUP_BYTES
USER_OFFSET = USER_FIRST * BLOCK
MACOS_OFFSET = MACOS_FIRST * BLOCK
ANDROID_BYTES = MACOS_OFFSET - USER_OFFSET
OLD_ANDROID_BYTES = BACKUP_OFFSET - USER_OFFSET
FILES = {
    "gpt-primary.before": PRIMARY_BYTES,
    "gpt-backup.before": BACKUP_BYTES,
    "gpt-primary.after": PRIMARY_BYTES,
    "gpt-backup.after": BACKUP_BYTES,
}

# Partition type identifiers are common to this profile. The disk identifier
# and unique partition identifiers always come from the target's own backup.
# Each tuple is (label, inclusive end LBA, attributes, type). No gaps from LBA 6.
_B = 1 << 50
_RO = 1 << 60
PROFILE = (
    ("ssd", 7, 0, "2c86e742-745e-4fdd-bfd8-b6a7ac638772"),
    ("persist", 32775, 0, "6c95e238-e343-4ba8-b489-8681ed22ad0b"),
    ("misc", 33031, 0, "82acc91f-357c-4a68-9c8f-689e1b1a23a1"),
    ("keystore", 33159, 0, "de7d4029-0f5b-41c8-ae7e-f6c023a02b33"),
    ("frp", 33287, 0, "91b72d4d-71e0-4cbf-9b8e-236381cff17a"),
    ("vbmeta_system_a", 33303, _RO, "1344859d-3a6a-4c14-a316-9e696b3a5400"),
    ("vbmeta_system_b", 33319, _RO | _B, "fe3ab853-5b66-4d4a-bf85-8d90af1c2c4a"),
    ("vbmeta_vendor_a", 33335, 0, "5a33b410-cd1f-4987-a6f3-1e6282a671d1"),
    ("vbmeta_vendor_b", 33351, _B, "fe3ab853-5b66-4d4a-bf85-8d90af1c2c4a"),
    ("metadata", 49735, 0, "988a98c9-2910-4123-aaec-1cf6b1bc28f9"),
    ("rawdump", 115271, 0, "66c9b323-f7fc-48b6-bf96-6f32e335a428"),
    ("splash_odm", 123627, 0, "0f067530-c185-41b8-ae6e-81fb2c3dd282"),
    ("hybridswap", 385771, 0, "19bd2752-dbde-477e-ab4e-4e5f8246ffc1"),
    ("super", 4444907, 0, "89a12de1-5e41-4cb3-8b4c-b1441eb5da38"),
    ("userdata", 124444666, 0, "1b81e7e6-f50d-419b-a739-2aeef8da3335"),
)


def _geometry(disk_bytes, sector_size):
    require(
        type(disk_bytes) is int
        and type(sector_size) is int
        and disk_bytes == DISK_BYTES
        and sector_size == BLOCK,
        "expected the 512 GB OPD2513 LUN0 with 4096-byte sectors",
    )


def _pair(primary, backup):
    require(
        type(primary) is bytes
        and type(backup) is bytes
        and len(primary) == PRIMARY_BYTES
        and len(backup) == BACKUP_BYTES,
        "invalid GPT region length or type",
    )
    return primary, backup


def read_pair(read, *, disk_bytes, sector_size):
    """Capture both raw regions, even during recovery. CRC checks follow in prepare/state."""
    _geometry(disk_bytes, sector_size)
    return _pair(read(0, PRIMARY_BYTES), read(BACKUP_OFFSET, BACKUP_BYTES))


def _blocks(disk_bytes, sector_size):
    require(type(disk_bytes) is int and type(sector_size) is int and sector_size == BLOCK
            and PRIMARY_BYTES + BACKUP_BYTES < disk_bytes < 1 << 63 and disk_bytes % BLOCK == 0,
            "无法确认主存储容量或 4 KiB 扇区")
    return disk_bytes // BLOCK


def read_edges(read, *, disk_bytes, sector_size):
    """Survey only. Always locate the second GPT from the measured capacity."""
    _blocks(disk_bytes, sector_size)
    return _pair(read(0, PRIMARY_BYTES), read(disk_bytes - BACKUP_BYTES, BACKUP_BYTES))


def _protective_mbr():
    mbr = bytearray(BLOCK)
    mbr[446:462] = bytes.fromhex("00000100eeffffff01000000ffffffff")
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def measure(primary, backup, *, disk_bytes, sector_size):
    """Allow variable super and userdata lengths for arithmetic only.

    Require the same partition order, types, attributes, no gaps or extra
    entries and a userdata partition extending all the way to the backup GPT.
    No partition ID is allocated here. A preview never grants write permission.
    """
    total = _blocks(disk_bytes, sector_size)
    gpt = GPT(*_pair(primary, backup), BLOCK, total)
    require(
        gpt.h["first"] == 6
        and gpt.h["last"] == total - 6
        and gpt.h["count"] == 32
        and primary[:BLOCK] == _protective_mbr()
        and not any(primary[BLOCK + 92 : 2 * BLOCK] + backup[-BLOCK + 92 :])
        and not any(primary[3 * BLOCK :] + backup[BLOCK:-BLOCK]),
        "unsupported stock GPT header, protective MBR or reserved space",
    )
    require(len(gpt.entries) == 15, "expected exactly 15 original Android partitions")
    first = 6
    for i, (label, end, flags, kind) in enumerate(PROFILE):
        row = gpt.table[i * 128 : (i + 1) * 128]
        if label == "super":
            end = gpt.entries[i]["end"]
        if label == "userdata":
            end = gpt.h["last"]
        expected = struct.pack("<QQQ72s", first, end, flags, label.encode("utf-16-le"))
        require(
            row[:16] == uuid.UUID(kind).bytes_le and row[16:32] != gpt.h["guid"] and row[32:] == expected,
            f"unexpected original Android partition {i + 1} ({label})",
        )
        first = end + 1
    user = gpt.entries[-1]
    limit = user["end"] + 1
    align = (1 << 20) // BLOCK
    stop = limit // align * align
    start = stop - MACOS_BYTES // BLOCK
    plan = dict(disk_bytes=disk_bytes, userdata_index=user["index"], userdata_first_lba=user["start"],
                old_android_bytes=(limit - user["start"]) * BLOCK, macos_bytes=MACOS_BYTES,
                tail_gap_bytes=(limit - stop) * BLOCK, writes_enabled=False)
    # Match GPT.split's arithmetic floor. This alone says nothing about
    # Android bootability, the 64 GiB cache or any board-specific offsets.
    if start - user["start"] < align:
        return gpt, dict(plan, profile="insufficient", android_bytes=None)
    fixed = (total == DISK_BLOCKS and user["start"] == USER_FIRST and limit == PROFILE[-1][1] + 1
             and start == MACOS_FIRST and stop == MACOS_LAST + 1)
    return gpt, dict(plan, profile="fixed" if fixed else "unqualified",
                     android_bytes=(start - user["start"]) * BLOCK, unixnu_index=16,
                     unixnu_first_lba=start, unixnu_last_lba=stop - 1)


def _stock(primary, backup):
    gpt, plan = measure(primary, backup, disk_bytes=DISK_BYTES, sector_size=BLOCK)
    require(plan["profile"] == "fixed", "当前容量或分区边界仅支持测算")
    return gpt


def transition_hint(primary, backup):
    """Allow a marker lookup only if a fixed-profile GPT write could be in progress.

    Backup-first ordering leaves either an intact original primary or an intact
    converted secondary. Never manufacture a replacement GPT here. Exact prefix,
    identity and both copies must still pass state() against the original archive.
    """
    _pair(primary, backup)
    if primary[:BLOCK] != _protective_mbr():
        return False
    guid = primary[BLOCK + 56:BLOCK + 72]
    for page, here, other, offset in ((primary[BLOCK:2 * BLOCK], 1, DISK_BLOCKS - 1, 2),
                                     (backup[-BLOCK:], DISK_BLOCKS - 1, 1, DISK_BLOCKS - 5)):
        # A partial header write can only change the two CRC fields.
        expected = struct.pack("<8sIIIIQQQQ16sQII", b"EFI PART", 0x10000, 92, 0, 0, here, other,
                               6, DISK_BLOCKS - 6, guid, offset, 32, 128)
        if page[:16] != expected[:16] or page[20:88] != expected[20:] or any(page[92:]):
            return False
    p, b = primary[2 * BLOCK:3 * BLOCK], backup[:BLOCK]
    old_end = 14 * 128 + 40
    if (p[:old_end] != b[:old_end] or p[old_end + 8:15 * 128] != b[old_end + 8:15 * 128]
            or any(p[16 * 128:] + b[16 * 128:] + primary[3 * BLOCK:] + backup[BLOCK:-BLOCK])):
        return False
    for page, lba, rows, converted in ((primary[BLOCK:2 * BLOCK], 1, p, False),
                                       (backup[-BLOCK:], DISK_BLOCKS - 1, b, True)):
        try:
            fields = header(page, BLOCK, lba, DISK_BLOCKS)
        except ValueError:
            continue
        if (fields["first"] != 6 or fields["last"] != DISK_BLOCKS - 6
                or fields["count"] != 32 or zlib.crc32(rows) != fields["crc"]):
            continue
        first = 6
        for i, (label, end, flags, kind) in enumerate(PROFILE):
            if converted and label == "userdata":
                end = MACOS_FIRST - 1
            row = rows[i * 128:(i + 1) * 128]
            if (row[:16] != uuid.UUID(kind).bytes_le
                    or row[32:] != struct.pack("<QQQ72s", first, end, flags, label.encode("utf-16-le"))):
                break
            first = end + 1
        else:
            new = rows[15 * 128:16 * 128]
            if not converted and not any(new):
                return True
            if (converted and new[:16] == LINUX_DATA and new[32:] == struct.pack(
                    "<QQQ72s", MACOS_FIRST, MACOS_LAST, 0, "unixnu".encode("utf-16-le"))):
                return True
    return False


def prepare(primary, backup, *, disk_bytes, sector_size):
    """Return the four immutable GPT buffers to persist before destructive work."""
    _geometry(disk_bytes, sector_size)
    original = _stock(primary, backup)
    new_primary, new_backup, _ = original.split(MACOS_BYTES, 15)
    files = {
        "gpt-primary.before": primary,
        "gpt-backup.before": backup,
        "gpt-primary.after": new_primary,
        "gpt-backup.after": new_backup,
    }
    validate(files)
    return files


def validate(files):
    """Verify both pairs including all CRCs, the exact delta, and fixed policy."""
    require(set(files) == set(FILES), "incomplete or unexpected GPT backup files")
    old, plan = measure(files["gpt-primary.before"], files["gpt-backup.before"],
                        disk_bytes=DISK_BYTES, sector_size=BLOCK)
    require(plan["profile"] == "fixed" and plan["old_android_bytes"] == OLD_ANDROID_BYTES
            and plan["android_bytes"] == ANDROID_BYTES, "备份与固定分区范围不符")
    new = GPT(*_pair(files["gpt-primary.after"], files["gpt-backup.after"]), BLOCK, DISK_BLOCKS)
    # Only userdata's last LBA, one new entry and the four header CRC fields may change.
    table = bytearray(old.table)
    struct.pack_into("<Q", table, 14 * 128 + 40, MACOS_FIRST - 1)
    unique = new.table[15 * 128 + 16 : 15 * 128 + 32]
    require(
        uuid.UUID(bytes_le=unique).version == 4 and unique != old.h["guid"],
        "bad unixnu partition identifier",
    )
    struct.pack_into(
        "<16s16sQQQ72s",
        table,
        15 * 128,
        LINUX_DATA,
        unique,
        MACOS_FIRST,
        MACOS_LAST,
        0,
        "unixnu".encode("utf-16-le"),
    )
    require(
        new.table == table and new.h["crc"] != old.h["crc"],
        "unexpected or ambiguous partition delta in converted GPT",
    )
    for before, after, h, t in (
        (old.primary, new.primary, BLOCK, 2 * BLOCK),
        (old.backup, new.backup, 4 * BLOCK, 0),
    ):
        expected = bytearray(before)
        expected[t : t + BLOCK] = table
        for pos in (h + 16, h + 88):
            expected[pos : pos + 4] = after[pos : pos + 4]
        require(after == expected, "unexpected disk identifier, header or reserved bytes")
    return plan


# (absolute disk byte offset, position in a concatenated primary + backup snapshot).
# The 32 entries fit exactly one page. Leave the protective MBR and padding untouched.
_STEPS = (
    (BACKUP_OFFSET, PRIMARY_BYTES),
    (DISK_BYTES - BLOCK, PRIMARY_BYTES + 4 * BLOCK),
    (2 * BLOCK, 2 * BLOCK),
    (BLOCK, BLOCK),
)


def _frames(files):
    before = files["gpt-primary.before"] + files["gpt-backup.before"]
    after = files["gpt-primary.after"] + files["gpt-backup.after"]
    frames = [before]
    for _, pos in _STEPS:
        old = frames[-1]
        frames.append(old[:pos] + after[pos : pos + BLOCK] + old[pos + BLOCK :])
    require(frames[-1] == after, "GPT plan would require out-of-scope writes")
    return frames


def _phase(frames, live):
    """Accept only a recorded checkpoint or a prefix write of the very next sector."""
    if live in frames:
        return frames.index(live)
    for index, (_, pos) in enumerate(_STEPS):
        before, after = frames[index : index + 2]
        if before[:pos] != live[:pos] or before[pos + BLOCK :] != live[pos + BLOCK :]:
            continue
        # Any real prefix must end by the first byte differing from the target.
        # Everything from there onward must still be the original snapshot.
        split = next(j for j in range(pos, pos + BLOCK) if live[j] != after[j])
        if live[split:] == before[split:]:
            return index
    raise ValueError("unknown GPT state or another device; refusing to overwrite")


def state(files, read, *, disk_bytes, sector_size):
    """Classify both on-disk tables relative to this installation's saved transaction."""
    files = dict(files)
    validate(files)
    frames = _frames(files)
    live = b"".join(read_pair(read, disk_bytes=disk_bytes, sector_size=sector_size))
    _phase(frames, live)
    if live == frames[0]:
        return "stock"
    return "converted" if live == frames[-1] else "partial"


def apply(files, read, write, sync, *, disk_bytes, sector_size, backup_verified, erase_userdata):
    """Commit or resume only the GPT. Caller must enforce the module's prerequisites.

    read(offset, size) returns exact immutable bytes, write(offset, data) returns
    the count actually written, and sync() must flush LUN0 or raise an exception.
    Never retry a failed operation internally. Each sector must pass a full
    two-region readback before the next sector is touched.
    """
    require(backup_verified is True and erase_userdata is True, "backup and erase consent required")
    files = dict(files)
    plan = validate(files)
    frames = _frames(files)

    def snapshot():
        return b"".join(read_pair(read, disk_bytes=disk_bytes, sector_size=sector_size))

    live = snapshot()
    start = _phase(frames, live)
    if live != frames[0]:
        # A previous attempt may have stopped between a write and its flush.
        sync()
        require(snapshot() == live, "GPT changed before resume")
    for i in range(start, len(_STEPS)):
        offset, pos = _STEPS[i]
        target = frames[i + 1]
        require(snapshot() == live, "GPT changed before write")
        written = write(offset, target[pos : pos + BLOCK])
        require(type(written) is int and written == BLOCK, "short GPT write; stop and inspect")
        sync()
        live = snapshot()
        require(live == target, "GPT readback mismatch; stop and inspect")
    require(live == frames[-1], "incomplete GPT conversion")
    GPT(live[:PRIMARY_BYTES], live[PRIMARY_BYTES:], BLOCK, DISK_BLOCKS)
    return plan


if __name__ == "__main__":
    import argparse
    import json
    from iceland_probe import regular

    parser = argparse.ArgumentParser(description="Measure original Android GPT files offline. No device access.")
    parser.add_argument("--primary", required=True)
    parser.add_argument("--backup", required=True)
    parser.add_argument("--disk-bytes", type=int, required=True, help="measured LUN0 byte count")
    parser.add_argument("--sector-size", type=int, required=True, help="measured logical sector size in bytes")
    args = parser.parse_args()
    try:
        _, summary = measure(regular(args.primary, PRIMARY_BYTES), regular(args.backup, BACKUP_BYTES),
                             disk_bytes=args.disk_bytes, sector_size=args.sector_size)
        print(json.dumps(summary, indent=2, sort_keys=True))
    except (OSError, ValueError, struct.error) as exc:
        parser.error(str(exc))
