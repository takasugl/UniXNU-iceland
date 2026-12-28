# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Private OPD2513 trial log codec. No device commands or boot authorization."""
from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import stat
import struct
import zlib

HERE = Path(__file__).resolve().parent
SIZE = 28 * 4096
OFFSET = 256 * 4096
REASONS = ('', 'storage', 'read', 'bsd', 'reset', 'panic', 'early panic', 'panic screen',
           'audit result', 'RAM binding', 'disk ready', 'root discovery', 'root mount',
           'root mounted', 'owner mounts', 'before launchd', 'vfs init', 'APFS probe', 'graphics probe',
           'mbuf init', 'socket init', 'device configuration', 'device configuration complete',
           'network startup', 'console ready', 'pseudo devices ready', 'IOBSD published',
           'late probe entry', 'before software AES', 'before keystore', 'before ACM', 'before Ethernet',
           'before Adreno', 'before software GPU', 'before HID', 'before touch', 'before USB',
           'before audio', 'before Wi-Fi', 'before Bluetooth', 'before keyboard', 'before power',
           'before video', 'before camera', 'before display', 'before DisplayPort',
           'post mount 5s', 'post mount 30s', 'post mount 90s')


def require(ok, error):
    if not ok:
        raise ValueError(error)


@dataclass(frozen=True)
class Record:
    sequence: int
    reason: str
    pages: int
    text: bytes


def valid_token(token):
    require(type(token) is bytes and len(token) == 16 and any(token), 'invalid run identifier')


def latest(data, token):
    valid_token(token)
    require(type(data) is bytes and len(data) == SIZE*2, 'short diagnostic capture')
    records = []
    for i in (0, 1):
        b = data[i*SIZE:(i+1)*SIZE]
        if zlib.crc32(b[:-4]) != int.from_bytes(b[-4:], 'big'):
            continue
        magic, run, seq, code, pages, size = struct.unpack_from('>8s16sIIQI', b)
        if magic != b'ICETR021' or run != token:
            continue
        require(1 <= seq <= 64 and (seq-1) % 2 == i and 0 < code < len(REASONS)
                and size <= SIZE-48 and not any(b[44+size:-4]), 'malformed diagnostic record')
        records.append(Record(seq, REASONS[code], pages, b[44:44+size]))
    require(records, 'no intact record for this run')
    records.sort(key=lambda x: x.sequence)
    if len(records) == 2:
        require(records[0].sequence+1 == records[1].sequence and records[0].pages <= records[1].pages,
                'inconsistent diagnostic history')
    return records[-1]


def private(folder):
    require(folder.is_absolute() and folder.resolve() == folder and '.git' not in folder.parts
            and not any((d/'.git').exists() for d in (folder, *folder.parents)), 'private output required')


def save(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        require(f.write(data) == len(data), 'short backup')
        f.flush()
        os.fsync(f.fileno())
    require(path.read_bytes() == data, 'backup mismatch')
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def binding(folder):
    private(folder)
    st = folder.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077,
            'insecure diagnostic folder')
    for name, length in (('before', 2*SIZE), ('run', 16)):
        st = (folder/name).lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
                and not st.st_mode & 0o077 and st.st_size == length, 'invalid local backup')
    require((folder/'before').read_bytes() == bytes(2*SIZE), 'occupied or changed diagnostic area')
    token = (folder/'run').read_bytes()
    valid_token(token)
    return token


def backup(folder, data):
    private(folder)
    require(type(data) is bytes and data == bytes(SIZE*2), 'refuse to overwrite existing data')
    folder.mkdir(mode=0o700)
    save(folder/'before', data)
    save(folder/'run', secrets.token_bytes(16))
    return binding(folder)


# Supplied bind() authenticates the owner, model, recovery and slot on each
# call and returns a pinned exec-out transport and a recovery boot ID.
GEOMETRY = ('id -u; getprop ro.bootmode; getprop ro.boot.slot_suffix; '
            'readlink -f /dev/block/by-name/rawdump; '
            'cat /sys/class/block/sda11/start /sys/class/block/sda11/size; '
            'blockdev --getss /dev/block/sda11; ls /sys/class/block/sda11/holders; '
            'grep -cE " /data | 8:11 " /proc/self/mountinfo')
EXPECTED = b'0\nrecovery\n_b\n/dev/block/sda11\n397888\n524288\n4096\n0\n'
READ = f'dd if=/dev/block/sda11 bs=4096 skip={OFFSET//4096} count={2*SIZE//4096} 2>/dev/null'


def snapshot(bind):
    command, session = bind()
    require(session and command(GEOMETRY) == EXPECTED, 'unexpected recovery or geometry')
    first = command(READ)
    require(type(first) is bytes and len(first) == SIZE*2, 'short diagnostic read')
    command, current = bind()
    require(current == session and command(GEOMETRY) == EXPECTED, 'device or mount changed')
    require(command(READ) == first and bind()[1] == session, 'unstable diagnostic area')
    return first


def prepare(bind, folder):
    return backup(folder, snapshot(bind))


def collect(bind, folder):
    token = binding(folder)
    data = snapshot(bind)
    record = latest(data, token)
    require(token == binding(folder), 'run changed')
    save(folder/'capture', data)
    save(folder/'console', record.text)
    return record
