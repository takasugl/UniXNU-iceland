#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host-only first-install artifacts for OPD2513 and macOS 27.3 build 26C5035r.

  python3 -B iceland_clean.py root IMAGES ROOT.img
  python3 -B iceland_clean.py verify-root ROOT.img
  sudo python3 -B iceland_clean.py seed IMAGES BASE.dbr
  python3 -B iceland_clean.py policy BASE.dbr ORIGINAL.h NEW.h
  sudo python3 -B iceland_clean.py account IMAGES BASE.dbr PRIVATE_DIR
  python3 -B iceland_clean.py verify BASE.dbr PRIVATE_DIR

IMAGES contains the three decrypted IPSW components below. Keep BASE.dbr
unchanged for this release family. Rebuild the resume-only kernel with NEW.h
and embed BASE.dbr in each boot package. The existing device's kernel and DBR
are incompatible. None of these commands flashes a device or edits a checkout.

Account creation is interactive on the build Mac. Only the private overlay
holds account changes. Never publish it or use it for an upgrade. The first
installer must write and verify every changed page at its indexed position,
then the bitmap and finally the header. No contiguous write of present.bin.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib

import iceland_layout as layout
from iceland_layout import BLOCK, packed, require

MIB = 1 << 20
VOLUME_UUID = '0D5A03BA-A045-4978-B6C0-F38FEBD8EC96'
POLICY_SHA256 = 'cf74a2567cfb93bf4c3438d1cfd761f0720694be037634db5e7da0e31b29957c'
ZERO = bytes(BLOCK)
META_BYTES = layout.METADATA_BLOCKS * BLOCK
MAX_PRESENT = 2 * packed.MAX_INPUT
WINDOWS = (
    ('OS', '141-22233-021.dmg', 14493417472, '40d8282eb8650da9b4d7437a981764c48d47ee4bdc5b8b362248f25ecbce0e70'),
    ('SystemOS', '141-22145-021.dmg', 2917138432, '14330ed990fe7022114b10718f4defe3049d49b6e5d52fd3ac71a487541cd1f3'),
    ('App', '141-22106-021.dmg', 54525952, '797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1'),
)


def _regular(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, 'invalid regular input file')
    return info.st_size


def _new(path):
    require(not os.path.lexists(path), 'output must be a new path')


def _return_to_caller(fd):
    if os.geteuid() == 0 and 'SUDO_UID' in os.environ and 'SUDO_GID' in os.environ:
        os.fchown(fd, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))


def _publish(path, writer):
    path = Path(path)
    _new(path)
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        writer(temp)
        temp.flush()
        _return_to_caller(temp.fileno())
        os.fsync(temp.fileno())
        os.link(temp.name, path)


def root_header():
    data = bytearray(BLOCK)
    offset = MIB
    for i, (name, _, size, sha) in enumerate(WINDOWS):
        struct.pack_into('<32sQQII32s', data, 24 + i * 128, name.encode(), offset, size, 512, 1,
                         bytes.fromhex(sha))
        offset += (size + MIB - 1) & -MIB
    struct.pack_into('<8sIIQ', data, 0, b'SHNGROOT', 1, len(WINDOWS), offset)
    data[-32:] = hashlib.sha256(data[:-32]).digest()
    layout.check_root(data)
    return bytes(data)


def _component(directory, spec, output=None):
    # This specific IPSW has three raw UDRW images. Bound the file itself
    # before handing it to the upstream host-independent disk image reader.
    from unixnu import udif
    name, filename, size, sha = spec
    path = Path(directory) / filename
    require(_regular(path, size) == size, f'unexpected {name} length')
    image = udif.Image(path)
    require(image.size == size and image.chunks is None, f'expected raw 26C5035r {name}')
    total, digest = 0, hashlib.sha256()
    for block in image.blocks():
        total += len(block)
        require(total <= size, 'component changed length')
        digest.update(block)
        if output is not None:
            require(output.write(block) == len(block), 'short root write')
    require(total == size and digest.hexdigest() == sha, f'wrong {name} build or digest')
    return path


def make_root(images_dir, output_path):
    """Build a new, private raw SHNGROOT file. Never target a device or userdata."""
    def write(out):
        out.write(root_header())
        out.write(bytes(MIB - BLOCK))
        for spec in WINDOWS:
            _component(images_dir, spec, out)
            out.write(bytes(-spec[2] % MIB))
        out.flush()
        verify_root(Path(out.name))
    _publish(output_path, write)


def verify_root(path):
    """Verify every byte of every immutable window, including zero padding."""
    path = Path(path)
    header = root_header()
    size = struct.unpack_from('<Q', header, 16)[0]
    require(_regular(path, size) == size, 'wrong root length')
    with path.open('rb') as src:
        require(src.read(BLOCK) == header and src.read(MIB - BLOCK) == bytes(MIB - BLOCK),
                'wrong root header or alignment')
        for name, _, length, sha in WINDOWS:
            digest = hashlib.sha256()
            for i in range(0, length, 8 * MIB):
                amount = min(8 * MIB, length - i)
                chunk = src.read(amount)
                require(len(chunk) == amount, 'short root read')
                digest.update(chunk)
            padding = -length % MIB
            require(digest.hexdigest() == sha and src.read(padding) == bytes(padding),
                    f'damaged {name} or padding')
        require(not src.read(1), 'trailing root data')
    return dict(root_bytes=size, root_digest=layout.ROOT_DIGEST)


def _checksum(page):
    """APFS object checksum, as in make-macos-data-seed.py."""
    lo = hi = 0
    for (word,) in struct.iter_unpack('<I', page[8:]):
        lo = (lo + word) % 0xffffffff
        hi = (hi + lo) % 0xffffffff
    c0 = 0xffffffff - ((lo + hi) % 0xffffffff)
    c1 = 0xffffffff - ((lo + c0) % 0xffffffff)
    return struct.pack('<II', c0, c1)


def _superblocks(pages):
    """Structural checks for offline replay. The Mac generation step also runs fsck_apfs."""
    nx = pages.get(0, ZERO)
    size, blocks = struct.unpack_from('<IQ', nx, 36)
    require(nx[32:36] == b'NXSB' and nx[:8] == _checksum(nx) and
            size == BLOCK and layout.DATA_BYTES - 64 * MIB <= size * blocks <= layout.DATA_BYTES,
            'invalid Data APFS container or geometry')
    container = bytes(nx[72:88])
    oid, = struct.unpack_from('<Q', nx, 184)
    require(any(container) and oid and not any(nx[192:184 + 100 * 8]),
            'expected one APFS volume in the Data container')
    found = False
    for page in pages.values():
        if page[32:36] != b'APSB' or page[:8] != _checksum(page):
            continue
        require(page[240:256] == uuid.UUID(VOLUME_UUID).bytes, 'wrong Data volume UUID')
        found |= struct.unpack_from('<Q', page, 8)[0] == oid
    require(found, 'missing checksummed Data volume superblock')
    return container


def _unpack(blob):
    logical, extents = packed.regions(blob)
    require(logical == layout.DATA_BYTES, 'expected a 283 GiB DBRDISK1')
    identity = packed.seed_identity(logical, extents)
    require(identity != layout.SEED_ID, 'refuse the existing installation seed')
    pages = {}
    for offset, extent in extents:
        for at in range(0, len(extent), BLOCK):
            page = extent[at:at + BLOCK]
            if page != ZERO:
                pages[(offset + at) // BLOCK] = page
    return identity, pages, _superblocks(pages)


def _header(identity):
    header = bytearray(BLOCK)
    struct.pack_into('<8sIIQ32sI', header, 0, b'SHNGDATA', 1, 64, layout.DATA_PAGES,
                     bytes.fromhex(identity), 2)
    struct.pack_into('<I', header, 60, zlib.crc32(header[:60]))
    return bytes(header)


def overlay_pages(metadata, present):
    """Unpack page indexes only. Use validate() to check the seed binding before installation."""
    require(len(metadata) == META_BYTES and 0 < len(present) <= MAX_PRESENT and not len(present) % BLOCK,
            'invalid initial overlay length')
    identity = metadata[24:56].hex()
    require(identity != layout.SEED_ID and metadata[:BLOCK] == _header(identity) and metadata[BLOCK] & 1,
            'invalid first-install header or missing new container')
    position = 0
    data = memoryview(present)
    for match in re.finditer(rb'[^\x00]', memoryview(metadata)[BLOCK:]):
        bits = metadata[BLOCK + match.start()]
        while bits:
            bit = bits & -bits
            index = match.start() * 8 + bit.bit_length() - 1
            require(index < layout.DATA_PAGES and position + BLOCK <= len(data),
                    'overlay bitmap exceeds payload')
            yield index, data[position:position + BLOCK]
            position += BLOCK
            bits ^= bit
    require(position == len(data), 'overlay has unused payload')


def validate(seed, root_header, metadata, present, *, expected=None):
    """Replay the initial overlay sparsely. Supply the trusted profile for byte-for-byte verification."""
    layout.check_root(root_header)
    base, pages, container = _unpack(seed)
    require(metadata[:BLOCK] == _header(base), 'initial overlay belongs to another base')
    for index, page in overlay_pages(metadata, present):
        require(page != pages.get(index, ZERO), 'extraneous unchanged page')
        if page == ZERO:
            del pages[index]
        else:
            pages[index] = page
    require(len(pages) * BLOCK < packed.MAX_INPUT and _superblocks(pages) != container,
            'expected an independent APFS installation')
    identity = packed.seed_identity(layout.DATA_BYTES, ((i * BLOCK, pages[i]) for i in sorted(pages)))
    require(identity not in (base, layout.SEED_ID), 'invalid reconstructed Data identity')
    profile = dict(format=1, root_digest=layout.ROOT_DIGEST, data_bytes=layout.DATA_BYTES,
                   seed_identity=base, data_identity=identity, present_pages=len(present) // BLOCK,
                   seed_sha256=hashlib.sha256(seed).hexdigest(),
                   metadata_sha256=hashlib.sha256(metadata).hexdigest(),
                   present_sha256=hashlib.sha256(present).hexdigest())
    if expected is not None:
        require(expected == profile, 'initial overlay does not match the expected profile')
    return profile


def build(seed, root_header, personalized):
    """Diff two independently generated DBRs, including explicit clears for pages absent in the second."""
    layout.check_root(root_header)
    base, old, old_container = _unpack(seed)
    identity, new, container = _unpack(personalized)
    require(old_container != container, 'expected a newly created APFS container')
    metadata = bytearray(META_BYTES)
    metadata[:BLOCK] = _header(base)
    changed = []
    for index in sorted(old.keys() | new.keys()):
        page = new.get(index, ZERO)
        if page != old.get(index, ZERO):
            metadata[BLOCK + (index >> 3)] |= 1 << (index & 7)
            changed.append(page)
    metadata, present = bytes(metadata), b''.join(changed)
    profile = validate(seed, root_header, metadata, present)
    require(profile['data_identity'] == identity, 'initial overlay fails exact DBR replay')
    return metadata, present, profile


def policy_header(seed, template):
    """Bind a fresh release to a new immutable base. Keep all resume checks, reject the 128 GiB variant."""
    require(hashlib.sha256(template).hexdigest() == POLICY_SHA256, 'expected the audited plus37 policy')
    identity = bytes.fromhex(_unpack(seed)[0])
    rows = [','.join(f'0x{v:02x}' for v in identity[i:i + 16]) for i in (0, 16)]
    marker = b'constexpr uint8_t kGrownIdentity[32] = {'
    start = template.index(marker) + len(marker)
    end = template.index(b'\n};', start)
    result = template[:start] + ('\n    ' + ',\n    '.join(rows)).encode() + template[end:]
    return result.replace(b'pages == kOld ? kOldIdentity : ', b'')


def _mac_preflight(images_dir):
    require(sys.platform == 'darwin' and os.geteuid() == 0,
            'creating a new APFS volume requires a Mac and sudo')
    _component(images_dir, WINDOWS[0])


def _generate(images_dir, output, account):
    _mac_preflight(images_dir)
    # The upstream account prompt opens /dev/tty itself. Neither password nor
    # user name is supplied via argv, environment, logs or a shared config.
    args = [sys.executable, '-B', layout.CORE / 'scripts/make-macos-data-seed.py',
            Path(images_dir).absolute() / WINDOWS[0][1], output, '--gib', '283',
            '--volume-uuid', VOLUME_UUID]
    if account:
        args.extend(['--interactive-user', '--skip-setup'])
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


def _account_records(point, account):
    """Check the newly generated volume locally without logging account details."""
    def local(relative):
        path = point
        for name in Path(relative).parts:
            path /= name
            require(name not in ('..', '/') and not path.is_symlink(), 'unexpected link in Data records')
        return path

    def record(path):
        try:
            obj = plistlib.loads(layout.read_file(path, 4 * MIB))
            require(isinstance(obj, dict), 'malformed Data record')
            return obj
        except (OSError, ValueError, plistlib.InvalidFileException):
            raise ValueError('invalid Data account record') from None

    require(not local('private/etc/kcpassword').exists(), 'automatic login is forbidden')
    prefs = local('Library/Preferences/com.apple.loginwindow.plist')
    require(not prefs.exists() or 'autoLoginUser' not in record(prefs), 'automatic login is forbidden')
    db = 'private/var/db/dslocal/nodes/Default'
    users = local(db + '/users')
    require(users.is_dir(), 'missing local directory on Data')
    candidates = []
    for item in users.glob('*.plist'):
        entry = record(item)
        if entry.get('uid') == ['501']:
            candidates.append(entry)
    done = local('private/var/db/.AppleSetupDone')
    require((done.is_file() if account else not done.exists()) and len(candidates) == int(account),
            'Data setup state does not match the requested installation')
    if not account:
        return
    entry = candidates[0]
    names, guids = entry.get('name'), entry.get('generateduid')
    require(isinstance(names, list) and len(names) == 1 and isinstance(names[0], str) and
            re.fullmatch(r'[a-z][a-z0-9_-]{0,31}', names[0]) and isinstance(guids, list) and len(guids) == 1 and
            guids[0] and entry.get('ShadowHashData') and entry.get('home') == ['/Users/' + names[0]] and
            local('Users/' + names[0] + '/.skipbuddy').is_file(), 'incomplete local administrator')
    for group in ('staff', 'admin'):
        obj = record(local(f'{db}/groups/{group}.plist'))
        require(names[0] in obj.get('users', []) and guids[0] in obj.get('groupmembers', []),
                'missing administrator group membership')


@contextmanager
def _scratch_store(raw, point=None):
    options = ['-nomount'] if point is None else ['-owners', 'on', '-mountpoint', point]
    attached = plistlib.loads(subprocess.check_output(
        ['hdiutil', 'attach', '-readonly', *options, '-nobrowse', '-imagekey',
         'diskimage-class=CRawDiskImage', '-plist', raw]))
    # Use the physical store in this attachment, never a device discovered
    # globally by label or UUID. The synthesized APFS container can appear first.
    stores = [e['dev-entry'] for e in attached.get('system-entities', [])
              if re.fullmatch(r'/dev/disk\d+', e.get('dev-entry', '')) and
              e.get('content-hint', '').upper() != 'EF57347C-0000-11AA-AA11-00306543ECAC']
    require(len(stores) == 1, 'expected one physical store for the private scratch image')
    store = stores[0]
    try:
        if point is not None:
            mounts = [Path(e['mount-point']).resolve() for e in attached['system-entities'] if e.get('mount-point')]
            require(mounts == [point.resolve()] and point.is_mount(), 'unexpected Data mount')
        yield store
    finally:
        subprocess.run(['hdiutil', 'detach', store], check=True, stdout=subprocess.DEVNULL)


def _check_apfs(blob, folder, *, account=None):
    """Only ever attach private images just created by the trusted Mac generator."""
    logical, extents = packed.regions(blob)
    require(logical == layout.DATA_BYTES, 'unexpected APFS image length')
    raw = folder / 'check.raw'
    with raw.open('xb') as out:
        out.truncate(logical)
        for offset, extent in extents:
            out.seek(offset)
            out.write(extent)
    with _scratch_store(raw) as store:
        subprocess.run(['/sbin/fsck_apfs', '-n', store.replace('/dev/', '/dev/r')],
                       check=True, stdout=subprocess.DEVNULL)
    if account is not None:
        point = folder / 'readonly'
        point.mkdir(mode=0o700)
        with _scratch_store(raw, point):
            _account_records(point, account)


def _fresh_dbr(images_dir, parent, account):
    with tempfile.TemporaryDirectory(prefix='.iceland-', dir=parent) as name:
        folder = Path(name).absolute()
        path = folder / 'fresh.dbr'
        _generate(images_dir, path, account)
        blob = layout.read_file(path, packed.MAX_INPUT)
        _unpack(blob)
        _check_apfs(blob, folder, account=account)
        return blob


def make_seed(images_dir, path):
    path = Path(path)
    _new(path)
    seed = _fresh_dbr(images_dir, path.parent, False)
    _publish(path, lambda out: out.write(seed))


def make_account(images_dir, base, private):
    """Initialize a new account overlay for this one installation only."""
    private = Path(private)
    _new(private)
    seed = layout.read_file(Path(base), packed.MAX_INPUT)
    _unpack(seed)
    personal = _fresh_dbr(images_dir, private.parent, True)
    metadata, present, profile = build(seed, root_header(), personal)
    private.mkdir(mode=0o700)
    directory = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, contents in (('metadata.bin', metadata), ('present.bin', present),
                               ('profile.json', (json.dumps(profile, sort_keys=True) + '\n').encode())):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=0o600, dir_fd=directory)
            with os.fdopen(fd, 'wb') as out:
                out.write(contents)
                out.flush()
                _return_to_caller(fd)
                os.fsync(fd)
        require(verify(base, private) == profile, 'private files failed readback')
        _return_to_caller(directory)
    finally:
        os.close(directory)
    return profile


def verify(base, private):
    private = Path(private)
    mode = private.lstat().st_mode
    require(stat.S_ISDIR(mode) and not mode & 0o077, 'expected a private directory')
    seed = layout.read_file(Path(base), packed.MAX_INPUT)
    metadata = layout.read_file(private / 'metadata.bin', META_BYTES)
    present = layout.read_file(private / 'present.bin', MAX_PRESENT)
    profile = json.loads(layout.read_file(private / 'profile.json', 4096))
    require(isinstance(profile, dict), 'expected a private profile')
    return validate(seed, root_header(), metadata, present, expected=profile)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for command, names in (('root', ('images', 'output')), ('verify-root', ('root',)),
                           ('seed', ('images', 'output')), ('policy', ('base', 'original', 'output')),
                           ('account', ('images', 'base', 'private')), ('verify', ('base', 'private'))):
        sub = commands.add_parser(command)
        for name in names:
            sub.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'root':
            make_root(args.images, args.output)
        elif args.command == 'verify-root':
            verify_root(args.root)
        elif args.command == 'seed':
            make_seed(args.images, args.output)
        elif args.command == 'policy':
            output = policy_header(layout.read_file(args.base, packed.MAX_INPUT),
                                   layout.read_file(args.original, 64 * 1024))
            _publish(args.output, lambda out: out.write(output))
        elif args.command == 'account':
            make_account(args.images, args.base, args.private)
        else:
            verify(args.base, args.private)
    except (OSError, ValueError, struct.error, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    print(json.dumps(dict(command=args.command, ok=True)))


if __name__ == '__main__':
    main()
