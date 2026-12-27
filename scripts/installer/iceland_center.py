# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 v0.2. Only the fixed, populated dual-boot installation is supported.
The Linux writer is disarmed by default. Simulation accepts ordinary images only.
No path here writes GPT, boot_a, userdata, SHNGROOT or the Data overlay.
"""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

import iceland_probe as probe
import iceland_origin as origin
import iceland_backup as backup
import iceland_update as updates
from iceland_layout import BLOCK, MACOS_BYTES, METADATA_BLOCKS, DATA_PAGES, ROOT_BLOCKS, require

M = 1 << 20
REGION = 512 * M
START = MACOS_BYTES - REGION
SOURCE = "651ce04e53e5c641a0e6c6c8364e786b1a68bafa1752a9f5c61df452a9220526"
KIT, PROOF, FACTORY, RECORD = 4 * M, M, 336 * M, 432 * M
PERSONAL = 3 * M
SLOTS = {1: 200 * M, 2: 268 * M}
DEFAULT = (0, 32, 0, bytes(32))
SELECT = struct.Struct("<8sQIIII32sIII32s")
ANCHOR = struct.Struct("<8sII32s32s")
BOOT = probe.BOOT_BYTES
ZERO = bytes(BLOCK)
OPERATOR = Path("/etc/iceland/operator-enabled")
require(
    START // BLOCK == 78512128 and START >= BLOCK * (ROOT_BLOCKS + METADATA_BLOCKS + DATA_PAGES),
    "maintenance overlaps a volume",
)
require(
    KIT + 192 * M <= SLOTS[1]
    and SLOTS[1] + 68 * M == SLOTS[2]
    and SLOTS[2] + 68 * M == FACTORY
    and FACTORY + BOOT == RECORD
    and RECORD + 16 * M < REGION,
    "incompatible area sizes",
)


def operator_enabled():
    """Both live writers and the UI reject mixed or damaged rehearsal profiles."""
    return (
        not os.path.lexists(OPERATOR.with_name("volume-tools"))
        and not os.path.lexists(OPERATOR.with_name("usb-host.pub"))
        and OPERATOR.is_file() and not OPERATOR.is_symlink()
        and OPERATOR.read_bytes().strip() == b"v0.2"
    )


def battery_percent():
    # OPD2513 uses the platform QCOM GLINK battery, never a dock battery.
    battery = Path("/sys/class/power_supply/qcom-battmgr-bat")
    try:
        if (battery / "type").read_text().strip() == "Battery":
            n = int((battery / "capacity").read_text().strip())
            if 0 <= n <= 100:
                return n
    except (OSError, ValueError):
        pass  # GLINK may still be starting
    return None


def digest(blob):
    return hashlib.sha256(blob).digest()


def pack(content):
    require(len(content) <= BLOCK - 32, "oversize record")
    block = content.ljust(BLOCK - 32, b"\0")
    return block + digest(block)


def valid_personal(page):
    return (len(page) == BLOCK and page[:8] == b"ICEADT01" and any(page[8:16]) and any(page[16:272])
            and pack(page[:272]) == page)


def valid_slot(item):
    idx, version, size, sha = item
    return item == DEFAULT or (
        idx in SLOTS
        and 32 < version <= updates.MAX_VERSION
        and 3 * BLOCK <= size <= 68 * M
        and size % BLOCK == 0
        and any(sha)
    )


def selector(seq, trial, active, other):
    require(
        0 < seq < 1 << 63 and trial in (0, 1) and valid_slot(active) and valid_slot(other),
        "invalid selector",
    )
    require(not active[0] or active[0] != other[0], "same image twice")
    require(not trial or (other[0] and other[1] > active[1]), "invalid trial target")
    return pack(SELECT.pack(b"ICESEL02", seq, trial, *active, *other))


def parse(page):
    try:
        tag, seq, trial, *slots = SELECT.unpack_from(page)
        a, b = tuple(slots[:4]), tuple(slots[4:])
        if selector(seq, trial, a, b) == page:
            return seq, trial, a, b
    except (ValueError, struct.error):
        pass
    return None


def proof(raw, signature, public_key):
    updates._authenticate(raw, signature, public_key)
    doc = json.loads(raw, object_pairs_hook=updates._unique)
    require(
        set(doc) == {"schema", "model", "base", "size", "kit", "loader", "installed"}
        and doc["schema"] == "ICEMNT02"
        and doc["model"] == "OPD2513"
        and doc["base"] == SOURCE
        and type(doc["size"]) is int
        and 0 < doc["size"] <= 192 * M
        and doc["size"] % BLOCK == 0,
        "invalid deployment manifest",
    )
    for k in ("kit", "loader", "installed"):
        require(len(doc[k]) == 64 and len(bytes.fromhex(doc[k])) == 32, "bad deployment digest")
    return doc


def provision_files(directory, public_key):
    root = Path(directory)
    raw = probe.regular(root / "manifest.json", 3000, exact=False)
    sig = probe.regular(root / "manifest.sig", 64)
    doc = proof(raw, sig, public_key)
    prefix = probe.regular(root / "loader.bin", M)
    kit = probe.regular(root / "linux-efi-kit.img", doc["size"])
    require(
        prefix[:8] == kit[:8] == b"ANDROID!"
        and digest(prefix).hex() == doc["loader"]
        and digest(kit).hex() == doc["kit"],
        "deployment payload mismatch",
    )
    return doc, prefix, kit


def anchor(doc):
    return pack(
        ANCHOR.pack(b"ICEMNT02", 2, doc["size"], bytes.fromhex(doc["kit"]), bytes.fromhex(doc["base"]))
    )


def _read(fd, offset, length):
    out = os.pread(fd, length, offset)
    require(len(out) == length, "short read")
    return out


class Store:
    """Address only a detached mock disk or a positively identified UFS partition."""

    def __init__(self, simulate=None, public_key=updates.PUBLIC_KEY, *, armed=False, checkpoint=None):
        self.sim = Path(simulate) if simulate is not None else None
        self.public_key = Path(public_key)
        self.armed = armed
        self.checkpoint = checkpoint or (lambda event: None)
        self.identity = None
        if self.sim is not None:
            require(self.sim.is_dir() and not self.sim.is_symlink(), "invalid mock root")

    @contextmanager
    def _file(self, kind, writable=False):
        require(kind in ("unixnu", "boot_b"), "protected volume")
        real = self.sim is None
        if real:
            require(not writable or operator_enabled(), "本次仅允许只读检测")
            node = probe._devices()[kind]
            dev = tuple(map(int, (node / "dev").read_text().split(":")))
            path = Path("/dev") / node.name
            size = MACOS_BYTES if kind == "unixnu" else BOOT
            base = START if kind == "unixnu" else 0
            require(probe._capacity(node) == size, "wrong capacity")
        else:
            path = self.sim / ("reserved.img" if kind == "unixnu" else "boot_b.img")
            size = REGION if kind == "unixnu" else BOOT
            base = 0

        def opened(flags):
            info = path.lstat()
            require(
                stat.S_ISBLK(info.st_mode) and info.st_rdev == os.makedev(*dev)
                if real
                else stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size,
                "wrong backing file",
            )
            fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
            if not os.path.samestat(info, os.fstat(fd)):
                os.close(fd)
                raise ValueError("device changed")
            return fd

        ctl = opened(os.O_RDONLY)
        changed = False
        try:
            if writable:
                require(self.armed and self.identity is not None, "not authorized")
                if real:
                    require(
                        self.identity["boot_session"] == probe._identity()["boot_session"]
                        and self.identity["slot"] == "b"
                        and probe._devices()[kind] == node,
                        "boot session or partition changed",
                    )
                    # BLKROSET only on the verified partition. Never unlock the whole LUN.
                    require(
                        struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 1,
                        "partition was not read-only",
                    )
                    fcntl.ioctl(ctl, 0x125D, struct.pack("i", 0))
                    changed = True
                    require(
                        struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 0,
                        "parent LUN or partition is read-only",
                    )
                fd = opened(os.O_RDWR | (os.O_EXCL if real else 0))
                try:
                    yield fd, base
                finally:
                    os.close(fd)
            else:
                yield ctl, base
        finally:
            try:
                if changed:
                    fcntl.ioctl(ctl, 0x125D, struct.pack("i", 1))
                    require(
                        struct.unpack("i", fcntl.ioctl(ctl, 0x125E, bytes(4)))[0] == 1,
                        "failed to restore read-only state",
                    )
            finally:
                os.close(ctl)

    def read(self, offset, size):
        require(0 <= offset and 0 < size <= REGION - offset, "out of bounds")
        with self._file("unixnu") as (fd, base):
            return _read(fd, base + offset, size)

    def _write(self, name, offset, data, *, loader=False):
        require(offset % BLOCK == 0 and len(data) % BLOCK == 0 and len(data) > 0, "unaligned write")
        if loader:
            require(
                name in ("install-loader", "restore-loader") and offset == 0 and len(data) == M,
                "invalid boot header range",
            )
        else:
            rules = {
                "base-selection": ((BLOCK,), BLOCK, BLOCK),
                "trial-ticket": ((3 * BLOCK,), BLOCK, BLOCK),
                "selector": ((BLOCK, 2 * BLOCK), BLOCK, BLOCK),
                "proof": ((PROOF,), BLOCK, BLOCK),
                "owner": ((0,), BLOCK, BLOCK),
                "kit": ((KIT,), BLOCK, 192 * M),
                "backup-original": ((FACTORY,), BOOT, BOOT),
                "backup-evidence": ((RECORD,), BLOCK, 16 * M),
                "inactive-image": (tuple(SLOTS.values()), 3 * BLOCK, 68 * M),
                "inactive-authorization": ((2 * M, 2 * M + BLOCK), BLOCK, BLOCK),
            }
            require(name in rules, "unknown operation")
            addresses, low, high = rules[name]
            require(
                offset in addresses and low <= len(data) <= high and offset + len(data) <= REGION,
                "invalid maintenance range",
            )
        with self._file("boot_b" if loader else "unixnu", True) as (fd, base):
            for pos in range(0, len(data), M):
                chunk = memoryview(data)[pos : pos + M]
                require(os.pwrite(fd, chunk, base + offset + pos) == len(chunk), "short write")
            os.fsync(fd)
            require(_read(fd, base + offset, len(data)) == data, "readback mismatch")
        self.checkpoint(name)

    def _empty(self):
        with self._file("unixnu") as (fd, base):
            zeros = bytes(4 * M)
            for offset in range(0, REGION, len(zeros)):
                require(_read(fd, base + offset, len(zeros)) == zeros, "维护区域已有内容，已禁止覆盖")

    def _resume(self, records):
        # The first durable record is the exact signed deployment authorization.
        # Resume only if *every* page is zero or matches this same installation,
        # including backup metadata. Never reclaim an unknown partially used tail.
        with self._file("unixnu") as (fd, base):
            pos = 0
            for _, offset, content in sorted(records, key=lambda item: item[1]) + [("", REGION, b"")]:
                require(pos <= offset, "overlapping installation records")
                while pos < offset:
                    n = min(4 * M, offset - pos)
                    require(_read(fd, base + pos, n) == bytes(n), "维护区域已有其他数据，已停止")
                    pos += n
                for index in range(0, len(content), 4 * M):
                    expect = memoryview(content)[index : index + 4 * M]
                    actual = _read(fd, base + pos, len(expect))
                    if actual != expect and actual != bytes(len(actual)):
                        require(
                            all(
                                actual[j : j + BLOCK] in (ZERO, expect[j : j + BLOCK])
                                for j in range(0, len(actual), BLOCK)
                            ),
                            "中断记录与本次安装不一致，已停止",
                        )
                    pos += len(actual)

    def _owner(self):
        buf = self.read(PROOF, BLOCK)
        length = struct.unpack_from("<I", buf)[0]
        require(0 < length <= 3000 and pack(buf[: 68 + length]) == buf, "invalid maintenance proof")
        raw, sig = buf[68 : 68 + length], buf[4:68]
        if b'"ICESTOCK1"' in raw:
            size, _ = origin.proof(raw, sig, self.public_key)["files"]["resident.img"]
            with self._file("boot_b") as (fd, base):
                image = _read(fd, base, BOOT)
            return origin.verify(
                raw, sig, self.public_key, image, self.read(FACTORY, BOOT), self.read(KIT, size)
            )
        return proof(raw, sig, self.public_key)

    def _stock_origin(self, doc):
        require(valid_personal(self.read(PERSONAL, BLOCK)), "本机安装标识缺失或已损坏")
        identity, files = probe._live() if self.sim is None else probe._simulation(self.sim)
        require(
            identity["boot_a_sha256"] == doc["base"] == probe.ANDROID_SHA256
            and identity["model"] == "OPD2513"
            and identity["disk_bytes"] == probe.DISK_BYTES
            and probe.digest(files["boot_b.img"]) == doc["installed"],
            "首装引导不匹配",
        )
        table = probe._disk(files["gpt-primary.img"], files["gpt-backup.img"])
        layout = probe.layout.preview(
            table,
            files["root-header.bin"],
            seed=doc["seed"],
            metadata=files["metadata.bin"],
            expected_seed=doc["seed_id"],
        )
        require(layout["mode"] == "inspect", "首装数据卷缺失")
        return dict(
            identity,
            layout=layout,
            boot_b_sha256=doc["installed"],
            installed_version="first-install",
            fresh_origin=True,
            data_seed_id=doc["seed_id"],
            writes_enabled=False,
        )

    def _admit(self):
        self.identity = None
        # Read the signed deployment proof before accepting any new loader hash.
        if self.sim is None:
            probe._identity()
        header = self.read(0, BLOCK)
        doc = None
        if header.startswith(b"ICEMNT02"):
            try:
                candidate = self._owner()
                if anchor(candidate) == header:
                    if "seed_id" in candidate:
                        self.identity = self._stock_origin(candidate)
                        return self.identity, candidate
                    doc = candidate
                    probe.KNOWN_IMAGES[doc["installed"]] = "plus32-gmem-maintenance"
            except (ValueError, updates.UpdateError):
                pass  # unknown occupancy is handled as read-only, never reclaim
        info = probe.probe(self.sim)
        require(
            info["boot_b_sha256"] in ({SOURCE, doc["installed"]} if doc else {SOURCE}),
            "此版本只接管已验证的 plus32 GMEM",
        )
        self.identity = info
        return info, doc

    def _gate(self):
        info, doc = self._admit()
        require(
            self.armed and info["slot"] == "b" and info["boot_environment"] == "uboot-ram",
            "需要已确认的 B 槽和内存维护环境",
        )
        if self.sim is None:
            require(
                operator_enabled() and os.geteuid() == 0,
                "本次仅允许只读检测",
            )
            charge = battery_percent()
            require(charge is not None and charge >= 30, "电池电量不足 30% 或无法确认")
        return info, doc

    def _state(self):
        pages = [self.read(i * BLOCK, BLOCK) for i in (1, 2)]
        states = [(s, i) for i, buf in enumerate(pages, 1) if (s := parse(buf))]
        require(states and (len(states) == 1 or states[0][0][0] != states[1][0][0]), "selector invalid")
        (seq, trial, a, b), page = max(states)
        return seq, trial, a, b, page, self.read(3 * BLOCK, BLOCK) == pages[page - 1]

    def inspect(self):
        info, doc = self._admit()
        info.update(
            occupied=not doc and self.read(0, BLOCK) != ZERO,
            owned=bool(doc),
            ready=False,
            active=32,
            alternate=32,
            trial=False,
            consumed=False,
        )
        if doc:
            seq, trial, a, b, _, pending = self._state()
            info.update(
                ready=info["boot_b_sha256"] == doc["installed"],
                active=a[1],
                alternate=b[1],
                trial=bool(trial),
                consumed=bool(trial and not pending and self.read(3 * BLOCK, BLOCK) == ZERO),
                generation=seq,
            )
        return info

    def backup(self, destination):
        self._admit()
        return backup.create_backup(destination, self.sim)

    def install(self, provision, snapshot, manifest_sha):
        """Read back the entire backup, kit and selection records before changing boot_b."""
        doc, prefix, kit = provision_files(provision, self.public_key)
        verified = backup._validated(snapshot, manifest_sha)
        info, owner = self._gate()
        require(verified["source"] == info and info["boot_b_sha256"] == SOURCE, "backup is stale")
        require(
            verified["storage"] == ("simulation" if self.sim else "usb"),
            "首次接管需要本次启动的外接存储备份",
        )
        original = probe.regular(Path(snapshot) / "boot_b.img", BOOT)
        require(
            digest(original).hex() == SOURCE and digest(prefix + original[M:]).hex() == doc["installed"],
            "wrong loader pair",
        )
        probe.KNOWN_IMAGES[doc["installed"]] = "plus32-gmem-maintenance"
        probe.inspect_boot(prefix + original[M:])
        if owner is None:
            sig = probe.regular(Path(provision) / "manifest.sig", 64)
            raw = probe.regular(Path(provision) / "manifest.json", 3000, exact=False)
            require(proof(raw, sig, self.public_key) == doc, "provision changed")
            evidence = b"".join(
                probe.regular(Path(snapshot) / k, v) for k, v in probe.SNAPSHOT.items() if k != "boot_b.img"
            )
            pos = 0
            for k, v in probe.SNAPSHOT.items():
                if k != "boot_b.img":
                    require(digest(evidence[pos : pos + v]).hex() == verified["files"][k], "backup changed")
                    pos += v
            authorization = pack(struct.pack("<I", len(raw)) + sig + raw)
            records = [
                ("proof", PROOF, authorization),
                ("backup-original", FACTORY, original),
                ("backup-evidence", RECORD, evidence),
                ("kit", KIT, kit),
                ("base-selection", BLOCK, selector(1, 0, DEFAULT, DEFAULT)),
            ]
            if self.read(PROOF, BLOCK) == authorization:
                self._resume(records)
            else:
                self._empty()
            for name, offset, content in records:
                if self.read(offset, len(content)) != content:
                    self._write(name, offset, content)
            self._write("owner", 0, anchor(doc))
        require(
            self._owner() == doc
            and self.read(0, BLOCK) == anchor(doc)
            and self.read(KIT, len(kit)) == kit
            and self.read(FACTORY, BOOT) == original,
            "deployment readback failed",
        )
        require(self._state()[2] == DEFAULT and not self._state()[1], "old deployment is not reset")
        require(probe.probe(self.sim) == info, "live state changed")
        self._write("install-loader", 0, prefix, loader=True)
        return self.inspect()

    def _installed(self):
        info, doc = self._gate()
        require(doc and info["boot_b_sha256"] == doc["installed"], "maintenance not installed")
        require(digest(self.read(FACTORY, BOOT)).hex() == doc["base"], "damaged factory backup")
        require(digest(self.read(KIT, doc["size"])).hex() == doc["kit"], "damaged recovery environment")
        return self._state()

    def _commit(self, seq, page, trial, a, b):
        content = selector(seq + 1, trial, a, b)
        if trial:
            self._write("trial-ticket", 3 * BLOCK, content)
        self._write("selector", BLOCK * (3 - page), content)
        if not trial and self.read(3 * BLOCK, BLOCK) != ZERO:
            self._write("trial-ticket", 3 * BLOCK, ZERO)
        require(
            self._state() == (seq + 1, trial, a, b, 3 - page, bool(trial)), "selector did not become active"
        )
        return self.inspect()

    def _compatible_update(self, payload):
        # Both generations share the signed release channel and disk geometry.
        # Only the installed origin decides which embedded Data image can resume.
        if self.identity.get("fresh_origin"):
            origin.validate_update(payload, self.identity["data_seed_id"])
        else:
            origin.validate_legacy_update(payload)

    def _verified_slot(self, item):
        idx, version, size, sha = item
        if not idx:
            require(item == DEFAULT, "invalid fallback")
            return
        sigpage = self.read(2 * M + (idx - 1) * BLOCK, BLOCK)
        length = struct.unpack_from("<I", sigpage)[0]
        require(0 < length <= 3000 and pack(sigpage[: 68 + length]) == sigpage, "damaged slot signature")
        raw = sigpage[68 : 68 + length]
        updates._authenticate(raw, sigpage[4:68], self.public_key)
        meta = json.loads(raw, object_pairs_hook=updates._unique)
        updates._validate(meta, updates.REPO, "boot", version - 1)
        require(updates._canonical(meta) == raw, "non-canonical update manifest")
        payload = self.read(SLOTS[idx], size)
        require(
            (meta["version"], meta["size"], meta["sha256"]) == (version, size, sha.hex())
            and digest(payload) == sha,
            "damaged slot image",
        )
        self._compatible_update(payload)

    def stage(self, folder, *, expected_sha256=None):
        seq, trial, a, b, page, _ = self._installed()
        require(not trial, "先处理已有的试启动")
        self._verified_slot(a)
        update = updates.verify(
            folder, current=max(a[1], b[1]), public_key=self.public_key, expected_sha256=expected_sha256
        )
        folder = Path(folder)
        payload = probe.regular(folder / "boot.img", update["size"])
        idx = 2 if a[0] == 1 else 1
        candidate = (idx, update["version"], len(payload), digest(payload))
        require(valid_slot(candidate) and candidate[3].hex() == update["sha256"], "package changed")
        self._compatible_update(payload)
        raw = probe.regular(folder / "manifest.json", 3000, exact=False)
        sig = probe.regular(folder / "manifest.sig", 64)
        updates._authenticate(raw, sig, self.public_key)
        require(
            raw
            == updates._canonical(
                {k: v for k, v in update.items() if k not in ("status", "path", "directory")}
            ),
            "package changed",
        )
        # If overwriting the last fallback, publish a valid default fallback first.
        if b[0] == idx:
            self._commit(seq, page, 0, a, DEFAULT)
            seq, _, a, _, page, _ = self._state()
        self._write("inactive-image", SLOTS[idx], payload)
        self._write(
            "inactive-authorization",
            2 * M + (idx - 1) * BLOCK,
            pack(struct.pack("<I", len(raw)) + sig + raw),
        )
        self._verified_slot(candidate)
        return self._commit(seq, page, 1, a, candidate)

    def finish(self, action):
        seq, trial, a, b, page, pending = self._installed()
        if action == "confirm":
            require(
                trial and not pending and self.read(3 * BLOCK, BLOCK) == ZERO,
                "需要先试启动并由用户确认已进入桌面",
            )
            self._verified_slot(b)
            return self._commit(seq, page, 0, b, a)
        if action == "cancel":
            require(trial, "没有试启动")
            self._verified_slot(a)
            return self._commit(seq, page, 0, a, DEFAULT)
        if action == "rollback":
            require(not trial and a != b, "没有上一版")
            self._verified_slot(b)
            return self._commit(seq, page, 0, b, a)
        if action == "factory":
            return self._commit(seq, page, 0, DEFAULT, DEFAULT)
        raise ValueError("未知操作")

    def restore_loader(self, snapshot, manifest_sha):
        """Explicit uninstall. Only the first MiB is writable, never stale GPT or Data."""
        evidence = backup._validated(snapshot, manifest_sha)
        info, _ = self._gate()
        require(
            evidence["source"] == info and evidence["storage"] == ("simulation" if self.sim else "usb"),
            "需要当前引导的独立备份",
        )
        self._installed()
        original = self.read(FACTORY, BOOT)
        require(digest(original).hex() == SOURCE, "factory digest changed")
        self.finish("factory")
        self._write("restore-loader", 0, original[:M], loader=True)
        require(probe.probe(self.sim)["boot_b_sha256"] == SOURCE, "boot loader recovery failed")
        return self.inspect()
