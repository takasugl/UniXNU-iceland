# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic LUN0 edges only. No block devices or device-specific identifiers."""

import struct
import unittest
import uuid
import zlib
from unittest.mock import Mock

import iceland_stock_gpt as gpt
from iceland_layout import BLOCK, DISK_BLOCKS, GPT

GEOMETRY = {"disk_bytes": 509725376512, "sector_size": 4096}
PERMISSION = dict(GEOMETRY, backup_verified=True, erase_userdata=True)
ORDER = [509725356032, 509725372416, 8192, 4096]


def _guid(n):
    return uuid.UUID(int=n, version=4).bytes_le


def stock(serial=1, *, blocks=DISK_BLOCKS, user_first=gpt.USER_FIRST):
    """Return synthetic 24 KiB primary and 20 KiB backup byte strings."""
    mbr = bytearray(BLOCK)
    mbr[446:462] = bytes.fromhex("00000100eeffffff01000000ffffffff")
    mbr[510:512] = b"\x55\xaa"
    table = bytearray(4 * BLOCK)
    start = 6
    for i, (name, end, flags, kind) in enumerate(gpt.PROFILE):
        if name == "super":
            end = user_first - 1
        if name == "userdata":
            end = blocks - 6
        struct.pack_into(
            "<16s16sQQQ72s",
            table,
            i * 128,
            uuid.UUID(kind).bytes_le,
            _guid(serial * 100 + i + 1),
            start,
            end,
            flags,
            name.encode("utf-16-le"),
        )
        start = end + 1

    def header(here, other, entries):
        buf = bytearray(BLOCK)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            buf,
            0,
            b"EFI PART",
            0x10000,
            92,
            0,
            0,
            here,
            other,
            6,
            blocks - 6,
            _guid(serial * 100),
            entries,
            32,
            128,
            zlib.crc32(table[:BLOCK]),
        )
        struct.pack_into("<I", buf, 16, zlib.crc32(buf[:92]))
        return buf

    return bytes(mbr + header(1, blocks - 1, 2) + table), bytes(table + header(blocks - 1, 1, blocks - 5))


def alter(pair, *, entry=None, header=None):
    """Make intentional, CRC-correct changes to both copies."""
    primary, backup = map(bytearray, pair)
    if entry is not None:
        pos, content = entry
        primary[8192 + pos : 8192 + pos + len(content)] = content
        backup[pos : pos + len(content)] = content
    for buf, offset in ((primary, BLOCK), (backup, 4 * BLOCK)):
        if header is not None:
            pos, content = header
            buf[offset + pos : offset + pos + len(content)] = content
        struct.pack_into("<I", buf, offset + 88, zlib.crc32(backup[:BLOCK]))
        struct.pack_into("<I", buf, offset + 16, 0)
        struct.pack_into("<I", buf, offset + 16, zlib.crc32(buf[offset : offset + 92]))
    return bytes(primary), bytes(backup)


class Disk:
    """Only two in-memory regions exist. Any read or write outside them fails."""

    def __init__(self, pair):
        self.primary, self.backup = map(bytearray, pair)
        self.events = []

    def read(self, off, size):
        self.events.append(("read", off))
        return {(0, 24576): bytes(self.primary), (509725356032, 20480): bytes(self.backup)}[off, size]

    def write(self, off, data):
        if off not in ORDER or not 0 < len(data) <= BLOCK:
            raise AssertionError("invalid GPT write")
        self.events.append(("write", off))
        buf, pos = (self.primary, off) if off < 24576 else (self.backup, off - 509725356032)
        buf[pos : pos + len(data)] = data
        return len(data)

    def sync(self):
        self.events.append(("sync",))

    def writes(self):
        return [e[1] for e in self.events if e[0] == "write"]


class StockTests(unittest.TestCase):
    def test_measured_plan_matches_core_without_authorizing_other_devices(self):
        for blocks, first in ((DISK_BLOCKS, gpt.USER_FIRST), (DISK_BLOCKS + 7, gpt.USER_FIRST),
                              (2 * DISK_BLOCKS, gpt.USER_FIRST), (DISK_BLOCKS, gpt.USER_FIRST + 256)):
            pair = stock(blocks=blocks, user_first=first)
            geometry = dict(GEOMETRY, disk_bytes=blocks * BLOCK)
            table, plan = gpt.measure(*pair, **geometry)
            expected = table.split(300 << 30, 15)[2]
            self.assertFalse(plan["writes_enabled"])
            self.assertEqual(plan["old_android_bytes"], expected["old_userdata_bytes"])
            self.assertEqual(plan["android_bytes"], expected["new_userdata_bytes"])
            self.assertEqual(plan["unixnu_first_lba"], expected["unixnu_start"])
            self.assertEqual(plan["unixnu_last_lba"], expected["unixnu_end"])
            self.assertEqual(plan["tail_gap_bytes"], expected["tail_gap_bytes"])
            self.assertEqual(plan["android_bytes"] + (300 << 30) + plan["tail_gap_bytes"],
                             plan["old_android_bytes"])
            if (blocks, first) == (DISK_BLOCKS, gpt.USER_FIRST):
                self.assertEqual(plan["profile"], "fixed")
                self.assertEqual(plan, gpt.validate(gpt.prepare(*pair, **GEOMETRY)))
            else:
                self.assertEqual(plan["profile"], "unqualified")
                with self.assertRaises(ValueError):
                    gpt.prepare(*pair, **geometry)

    def test_small_capacity_and_alignment_cannot_produce_negative_space(self):
        for blocks in (DISK_BLOCKS // 2, gpt.USER_FIRST + (300 << 30) // BLOCK + 5):
            pair = stock(blocks=blocks)
            _, plan = gpt.measure(*pair, disk_bytes=blocks * BLOCK, sector_size=BLOCK)
            self.assertEqual(plan["profile"], "insufficient")
            self.assertIsNone(plan["android_bytes"])
            self.assertNotIn("unixnu_first_lba", plan)
            self.assertFalse(plan["writes_enabled"])

    def test_measurement_requires_agreeing_copies_and_full_android_profile(self):
        for pair in (alter(stock(), entry=(14 * 128 + 40, struct.pack("<Q", DISK_BLOCKS - 7))),
                     alter(stock(), entry=(13 * 128 + 56, b"L")),
                     alter(stock(), entry=(14 * 128 + 32, struct.pack("<Q", gpt.USER_FIRST + 1))),
                     (stock()[0], stock(2)[1]), stock(blocks=DISK_BLOCKS + 1)):
            with self.assertRaises(ValueError):
                gpt.measure(*pair, **GEOMETRY)
        for geometry in (dict(GEOMETRY, disk_bytes=0), dict(GEOMETRY, disk_bytes=gpt.DISK_BYTES + 1),
                         dict(GEOMETRY, sector_size=512), dict(GEOMETRY, disk_bytes=float(gpt.DISK_BYTES))):
            read = Mock()
            with self.assertRaises(ValueError):
                gpt.read_edges(read, **geometry)
            read.assert_not_called()

    def test_fixed_profile(self):
        pair = stock()
        files = gpt.prepare(*pair, **GEOMETRY)
        self.assertEqual((files["gpt-primary.before"], files["gpt-backup.before"]), pair)
        plan = gpt.validate(files)
        self.assertEqual(plan["android_bytes"], 169395437568)
        self.assertEqual(plan["macos_bytes"], 300 << 30)
        new = GPT(files["gpt-primary.after"], files["gpt-backup.after"], BLOCK, DISK_BLOCKS)
        self.assertEqual([entry["name"] for entry in new.entries[-2:]], ["userdata", "unixnu"])
        self.assertEqual(new.entries[14]["end"], 45801215)
        self.assertEqual(new.entries[15]["start"], 45801216)
        self.assertEqual(new.entries[15]["end"], 124444415)
        with self.assertRaises(ValueError):
            gpt.prepare(new.primary, new.backup, **GEOMETRY)
        self.assertEqual(new.primary[:BLOCK], pair[0][:BLOCK])
        self.assertEqual(new.table[: 14 * 128 + 40], pair[0][8192 : 8192 + 14 * 128 + 40])
        self.assertEqual(plan["old_android_bytes"], 491519012864)
        self.assertEqual(plan["tail_gap_bytes"], 1028096)
        self.assertEqual((gpt.USER_OFFSET, gpt.MACOS_OFFSET), (18206343168, 187601780736))

    def test_wrong_capacity_or_sector_rejected_before_io(self):
        for geometry in (
            dict(GEOMETRY, disk_bytes=gpt.DISK_BYTES + BLOCK),
            dict(GEOMETRY, disk_bytes=gpt.DISK_BYTES // 2),
            dict(GEOMETRY, sector_size=512),
        ):
            read = Mock()
            with self.assertRaises(ValueError):
                gpt.read_pair(read, **geometry)
            read.assert_not_called()
            with self.assertRaises(ValueError):
                gpt.prepare(*stock(), **geometry)

    def test_reject_corrupt_or_disagreeing_copies(self):
        p, b = stock()
        for pair in ((p, stock(2)[1]), (p[:-1], b), (p, b[:-1])):
            with self.assertRaises(ValueError):
                gpt.prepare(*pair, **GEOMETRY)
        for which, pos in ((0, 446), (0, BLOCK + 16), (0, 8192), (1, 16), (1, -BLOCK + 16), (1, BLOCK)):
            pair = list(stock())
            raw = bytearray(pair[which])
            raw[pos] ^= 1
            pair[which] = bytes(raw)
            with self.subTest(which=which, pos=pos), self.assertRaises(ValueError):
                gpt.prepare(*pair, **GEOMETRY)

    def test_unknown_partitions_rejected_even_with_matching_valid_crcs(self):
        for change in (
            {"entry": (0, _guid(992))},  # Wrong partition type.
            {"entry": (6 * 128 + 48, bytes(8))},  # B hint lost.
            {"entry": (13 * 128 + 40, struct.pack("<Q", 4444906))},
            {"entry": (14 * 128 + 32, struct.pack("<Q", 4444909))},
            {"entry": (14 * 128 + 40, struct.pack("<Q", 124444665))},
            {"entry": (14 * 128 + 56, b"U")},
            {"entry": (14 * 128 + 126, b"X")},  # Bytes hidden after a NUL.
            {"entry": (0, bytes(128))},
            {"header": (92, b"X")},
        ):
            pair = alter(stock(), **change)
            GPT(*pair, BLOCK, DISK_BLOCKS)
            with self.subTest(change=change), self.assertRaises(ValueError):
                gpt.prepare(*pair, **GEOMETRY)

    def test_reject_unrelated_or_recomputed_after_pair(self):
        files = gpt.prepare(*stock(), **GEOMETRY)
        after = files["gpt-primary.after"], files["gpt-backup.after"]
        for change in (
            {"entry": (16, _guid(812))},
            {"entry": (15 * 128, _guid(813))},
            {"entry": (15 * 128 + 32, struct.pack("<Q", 45801217))},
            {"entry": (15 * 128 + 56, b"z")},
            {"header": (56, _guid(818))},
            {"header": (100, b"x")},
        ):
            p, b = alter(after, **change)
            GPT(p, b, BLOCK, DISK_BLOCKS)
            with self.subTest(change=change), self.assertRaises(ValueError):
                gpt.validate({**files, "gpt-primary.after": p, "gpt-backup.after": b})


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.pair = stock()
        self.files = gpt.prepare(*self.pair, **GEOMETRY)
        self.after = self.files["gpt-primary.after"], self.files["gpt-backup.after"]

    def apply(self, disk, **kwargs):
        return gpt.apply(self.files, disk.read, disk.write, disk.sync, **{**PERMISSION, **kwargs})

    def state(self, disk):
        return gpt.state(self.files, disk.read, **GEOMETRY)

    def test_no_write_without_explicit_approval_and_verified_archive(self):
        for gate in ("erase_userdata", "backup_verified"):
            for value in (False, None, 1, "yes"):
                disk = Disk(self.pair)
                with self.assertRaises(ValueError):
                    self.apply(disk, **{gate: value})
                self.assertFalse(disk.events)
        for key in gpt.FILES:
            disk = Disk(self.pair)
            files = self.files.copy()
            del files[key]
            with self.assertRaises(ValueError):
                gpt.apply(files, disk.read, disk.write, disk.sync, **PERMISSION)
            self.assertFalse(disk.writes())

    def test_write_sync_verify_order_and_repeat(self):
        disk = Disk(self.pair)
        self.assertEqual(self.state(disk), "stock")
        self.assertEqual(self.apply(disk), gpt.validate(self.files))
        self.assertEqual(self.state(disk), "converted")
        self.assertEqual(gpt.read_pair(disk.read, **GEOMETRY), self.after)
        self.apply(disk)
        self.assertEqual(disk.writes(), ORDER)
        for i, event in enumerate(disk.events):
            if event[0] == "write":
                self.assertEqual(
                    disk.events[i + 1 : i + 4], [("sync",), ("read", 0), ("read", 509725356032)]
                )

    def test_power_loss_after_each_sector_can_resume(self):
        for index, offset in enumerate(ORDER):
            with self.subTest(offset=offset):
                disk = Disk(self.pair)

                def fail_sync(disk=disk, offset=offset):
                    if disk.writes()[-1] == offset:
                        raise OSError("power interruption")

                with self.assertRaises(OSError):
                    gpt.apply(self.files, disk.read, disk.write, fail_sync, **PERMISSION)
                self.assertEqual(disk.writes(), ORDER[: index + 1])
                self.assertEqual(self.state(disk), "partial" if index < 3 else "converted")
                self.apply(disk)
                self.assertEqual(disk.writes(), ORDER)
                self.assertEqual(self.state(disk), "converted")

    def test_short_write_must_stop_and_resume_only_with_same_archive(self):
        for index, offset in enumerate(ORDER):
            with self.subTest(offset=offset):
                disk = Disk(self.pair)

                def torn(off, data, disk=disk, offset=offset):
                    count = 1941 if off in (8192, ORDER[0]) else 44
                    return disk.write(off, data[:count] if off == offset else data)

                with self.assertRaises(ValueError):
                    gpt.apply(self.files, disk.read, torn, disk.sync, **PERMISSION)
                self.assertEqual(disk.writes(), ORDER[: index + 1])
                self.assertEqual(self.state(disk), "partial")
                self.apply(disk)
                self.assertEqual(disk.writes(), ORDER[:index] + [offset] + ORDER[index:])
                self.assertEqual(self.state(disk), "converted")

    def test_refuse_unknown_mixed_storage_or_reordered_writes(self):
        p, b = self.pair
        new_p, new_b = self.after
        for pair in (
            stock(2),
            (new_p, b),  # Primary changed before backup.
            (p, b[:-BLOCK] + new_b[-BLOCK:]),  # Header changed before table.
            (p, new_b[:1950] + b"X" + b[1951:]),
            (b"X" + p[1:], new_b),
        ):
            disk = Disk(pair)
            with self.assertRaises(ValueError):
                self.state(disk)
            with self.assertRaises(ValueError):
                self.apply(disk)
            self.assertFalse(disk.writes())

    def test_short_read_and_failed_readback_stop_before_primary(self):
        disk = Disk(self.pair)
        with self.assertRaises(ValueError):
            gpt.apply(
                self.files, lambda off, n: disk.read(off, n)[:-1], disk.write, disk.sync, **PERMISSION
            )
        self.assertFalse(disk.writes())

        def corrupt():
            disk.backup[99] ^= 1

        with self.assertRaises(ValueError):
            gpt.apply(self.files, disk.read, disk.write, corrupt, **PERMISSION)
        self.assertEqual(disk.writes(), ORDER[:1])
        self.assertEqual(disk.primary, self.pair[0])


if __name__ == "__main__":
    unittest.main()
