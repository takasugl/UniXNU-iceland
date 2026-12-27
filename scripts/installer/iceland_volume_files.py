# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Populate new Iceland Data and Preboot volumes in a private Linux mount namespace.

The caller authenticates and mounts the images, checks mount modes and discards
the whole new store on failure. Populate requires empty destinations. Verify
uses only reads and is intended for a second, read-only mount of the result.

File layout and xattr policy follow yzddmr6/onepluspad-2pro-macos v0.16.0,
image/{build_volumes.py,data-template.sh,system-cryptex.sh} (BSD-2-Clause-Patent).
Personalization follows Iceland's own iceland_account. No passwords, command
lines, account diagnostics, external archives or copying into System.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import stat
import uuid

import iceland_account as account
import iceland_clean as clean
import iceland_layout as layout
from iceland_account import _path
from iceland_layout import require

DYLD = 'System/Library/dyld'
SAFARI = 'System/Applications/Safari.app/Contents/MacOS/Safari'
STICKY = ('private/tmp', 'private/var/tmp', 'Volumes')
RUNTIME = ('private/var/log', 'private/var/run', 'private/var/vm', 'private/var/folders')
GROUPS = tuple(account.DEFAULT + '/groups/' + group + '.plist' for group in ('admin', 'staff'))
SETUP = 'Library/Managed Preferences/com.apple.SetupAssistant.managed.plist'
DONE = 'private/var/db/.AppleSetupDone'
ZONE = 'private/etc/localtime'
INPUT = 'Library/Preferences/com.apple.HIToolbox.plist'
FOLDERS = ('Desktop', 'Documents', 'Downloads', 'Library', 'Movies', 'Music', 'Pictures')
EXCLUDED = {'osx.com.apple.' + suffix for suffix in ('decmpfs', 'ResourceFork', 'fs.symlink', 'fs.firmlink')}
CHUNK = 1 << 20


@contextmanager
def _private(message):
    try:
        yield
    except Exception:
        # Even an ordinary filesystem exception may include an account name.
        raise ValueError(message) from None


def _roots(target, *sources, write):
    roots = (target, *sources)
    for i, root in enumerate(roots):
        require(root.is_dir() and not root.is_symlink(), 'expected volume root')
        for other in roots[:i]:
            a, b = root.resolve(strict=True), other.resolve(strict=True)
            require(not a.is_relative_to(b) and not b.is_relative_to(a) and not a.samefile(b),
                    'overlapping volumes')
    require(not write or not any(target.iterdir()), 'expected empty volume')


def _owner(path):
    info = path.lstat()
    return info.st_uid, info.st_gid


def _attributes(path):
    result = {}
    for key in os.listxattr(path, follow_symlinks=False):
        if key == account.ARCHIVE_ATTR:
            result[key] = account._archive_flags(path)
        elif key.startswith('osx.') and key not in EXCLUDED:
            result[key] = os.getxattr(path, key, follow_symlinks=False)
    return result


def _transfer_attrs(source, target, write):
    expected = _attributes(source)
    if write:
        for key, value in expected.items():
            os.setxattr(target, key, value, follow_symlinks=False)
    require(_attributes(target) == expected, 'APFS attributes mismatch')


def _compare(source, target):
    with source.open('rb') as left, target.open('rb') as right:
        while True:
            chunk = left.read(CHUNK)
            require(chunk == right.read(CHUNK), 'file readback mismatch')
            if not chunk:
                return


def _mirror(source, target, *, write, os_cache=False, changed=(), additions=()):
    """Copy logical bytes, not APFS compression, symlink or firmlink storage."""
    links = {}

    def extras(directory, original):
        for child in directory.iterdir():
            if child.name not in original:
                require(child.relative_to(target) in additions, 'unexpected file')
                if stat.S_ISDIR(child.lstat().st_mode):
                    extras(child, ())

    def visit(src, dst, relative):
        info = src.lstat()
        kind = stat.S_IFMT(info.st_mode)
        require(kind in (stat.S_IFREG, stat.S_IFLNK, stat.S_IFDIR), 'unsupported file type')
        if relative in changed:
            # Account files replaced after the template copy are checked separately.
            return
        if not write:
            require(stat.S_IFMT(dst.lstat().st_mode) == kind, 'wrong object type')
        if kind == stat.S_IFDIR:
            if write and relative:
                dst.mkdir()
            children = set()
            for child in src.iterdir():
                if (os_cache and relative == DYLD and
                        child.name.startswith(('dyld_shared_cache_x86_64', 'aot_shared_cache'))):
                    continue
                children.add(child.name)
                visit(child, dst / child.name, relative + '/' + child.name if relative else child.name)
            if not write:
                extras(dst, children)
        elif kind == stat.S_IFLNK:
            if write:
                dst.symlink_to(os.readlink(src))
            else:
                require(os.readlink(src) == os.readlink(dst), 'link readback mismatch')
        else:
            if info.st_nlink > 1:
                first = links.setdefault((info.st_dev, info.st_ino), dst)
                if first != dst:
                    if write:
                        os.link(first, dst, follow_symlinks=False)
                    else:
                        require(first.samefile(dst), 'broken hard link')
                    return
            if write:
                with src.open('rb') as left, dst.open('xb') as right:
                    shutil.copyfileobj(left, right, CHUNK)
                require(dst.lstat().st_size == info.st_size, 'short copy')
            else:
                _compare(src, dst)
        mode = 0o1777 if additions and relative in STICKY else stat.S_IMODE(info.st_mode)
        if write:
            os.lchown(dst, *_owner(src))
            # linux-apfs sets its own fixed permissions on symlinks.
            if kind != stat.S_IFLNK:
                dst.chmod(mode)
                os.utime(dst, ns=(info.st_atime_ns, info.st_mtime_ns))
        else:
            require(_owner(src) == _owner(dst) and (kind == stat.S_IFLNK or
                    stat.S_IMODE(dst.lstat().st_mode) == mode), 'file metadata mismatch')
        _transfer_attrs(src, dst, write)

    visit(source, target, '')


def _nonempty(root, relative):
    file = _path(root, relative)
    require(file.is_file() and file.stat().st_size > 0, 'incomplete input')


def _preboot(system_os, app, preboot, write):
    _roots(preboot, system_os, app, write=write)
    _nonempty(system_os, DYLD + '/dyld_shared_cache_arm64e')
    _nonempty(app, SAFARI)
    for source, name in ((app, 'App'), (system_os, 'OS')):
        target = _path(preboot, 'Cryptexes/' + name, mkdir=write)
        _mirror(source, target, write=write, os_cache=name == 'OS')
    require({p.name for p in preboot.iterdir()} == {'Cryptexes'} and
            {p.name for p in (preboot / 'Cryptexes').iterdir()} == {'App', 'OS'}, 'unexpected Preboot entry')


def _firmlinks(system):
    links = layout.read_file(_path(system, 'usr/share/firmlinks'), 1 << 20)
    for row in links.decode().splitlines():
        if not row.strip() or row.startswith('#'):
            continue
        source, dest = row.split('\t')
        require(source.startswith('/') and all(part not in ('', '.', '..')
                for part in (source[1:] + '/' + dest).split('/')), 'invalid firmlink')
        if _path(system, source[1:]).is_dir():
            yield dest


def _validate(record, region):
    require(region in ('zh_CN', 'en_US'), 'unsupported region')
    if record is None:
        return
    keys = ('name realname uid gid home shell generateduid passwd authentication_authority '
            'ShadowHashData _writers_passwd _writers_realname _writers_hint').split()
    name, = record['name']
    guid, = record['generateduid']
    shadow, = record['ShadowHashData']
    require(set(record) == set(keys) and re.fullmatch('[a-z][a-z0-9_-]{0,31}', name) and
            name not in account.RESERVED and record['name'] == [name] and record['uid'] == ['501'] and
            record['gid'] == ['20'] and record['home'] == ['/Users/' + name] and uuid.UUID(guid).version == 4 and
            record['passwd'] == ['********'] and isinstance(shadow, bytes) and shadow, 'invalid account record')


def _groups(template, record):
    for group in GROUPS:
        entry = account._read(_path(template, group))
        for key, member in (('users', record['name'][0]), ('groupmembers', record['generateduid'][0])):
            if member not in entry.setdefault(key, []):
                entry[key].append(member)
        yield group, entry


def _install_account(template, data, record, region):
    name, guid = record['name'][0], record['generateduid'][0]
    for path in _path(data, account.DEFAULT + '/users').glob('*.plist'):
        entry = account._read(path)
        require(name not in entry.get('name', []) and guid not in entry.get('generateduid', []), 'existing account')
    user = account.DEFAULT + '/users/' + name + '.plist'
    require(not _path(data, user).exists(), 'existing user file')
    account._put(data, user, record)
    for group, entry in _groups(template, record):
        account._put(data, group, entry)
    home = account._home(template, data, name, region)
    account._localize(data, home, region)
    account._put(data, SETUP, {'SkipSetupItems': account.SKIP}, mode=0o644)
    account._put(data, DONE, b'', mode=0o644)


def _originals(template, region):
    """Choose the same non-localized and localized sources as account._home."""
    users = _path(template, 'Library/User Template')
    choices = ('zh_CN.lproj', 'zh-Hans.lproj', 'zh.lproj') if region == 'zh_CN' else ('en_US.lproj', 'en.lproj')
    localized = next((p for p in choices if _path(users, p).is_dir()), 'English.lproj')
    originals = {}
    for part in ('Non_localized', localized):
        root = _path(users, part)
        pending = [root]
        while pending:
            for child in pending.pop().iterdir():
                if stat.S_ISDIR(child.lstat().st_mode):
                    pending.append(child)
                originals[child.relative_to(root)] = child
    return originals


def _additions(directories, record, region, originals):
    result = {Path(p) for p in directories}
    if record is not None:
        name = record['name'][0]
        home = Path('Users') / name
        result.update((Path(account.GLOBAL), Path(SETUP), Path(DONE),
                       Path(account.DEFAULT) / 'users' / (name + '.plist')))
        result.update(home / part for part in (*FOLDERS, *originals, account.GLOBAL, '.skipbuddy'))
        if region == 'zh_CN':
            result.update((Path(ZONE), home / INPUT))
    return result | {parent for path in result for parent in path.parents}


def _check_account(template, data, record, region, write, originals):
    name = record['name'][0]
    entry = _path(data, account.DEFAULT + '/users/' + name + '.plist')
    home = _path(data, 'Users/' + name)
    require(account._read(entry) == record and _owner(entry) == (0, 0) and
            stat.S_IMODE(entry.stat().st_mode) == 0o600 and _owner(home) == (501, 20) and
            stat.S_IMODE(home.stat().st_mode) == 0o750 and
            account._read(_path(data, SETUP)) == {'SkipSetupItems': account.SKIP} and
            all(_path(home, folder).is_dir() for folder in FOLDERS),
            'account readback failed')
    for group, expected in _groups(template, record):
        path = _path(data, group)
        require(account._read(path) == expected and stat.S_IMODE(path.stat().st_mode) == 0o600 and
                _owner(path) == (0, 0), 'group readback mismatch')
    for base, source, owner, mode in (
        (data, _path(template, account.GLOBAL), (0, 0), 0o644),
        (home, originals.get(Path(account.GLOBAL)), (501, 20), 0o600),
    ):
        path = _path(base, account.GLOBAL)
        expected = account._read(source) if source is not None and source.exists() else {}
        expected.update(AppleLocale=region, AppleLanguages=['zh-Hans-CN', 'en-CN'] if region == 'zh_CN' else ['en-US'])
        require(account._read(path) == expected and _owner(path) == owner and
                stat.S_IMODE(path.stat().st_mode) == mode, 'preference readback mismatch')
    if region == 'zh_CN':
        zone = _path(data, 'private/etc') / 'localtime'
        require(os.readlink(zone) == '/var/db/timezone/zoneinfo/Asia/Shanghai' and
                account._read(_path(home, INPUT))['AppleEnabledInputSources'], 'localization mismatch')
    # Iceland's account helper replaces preferences and copies the localized
    # home. Carry ordinary Apple xattrs across those file replacements too.
    for relative in (*GROUPS, account.GLOBAL, SETUP):
        source = _path(template, relative)
        if source.exists():
            _transfer_attrs(source, _path(data, relative), write)
    for relative, source in originals.items():
        target = _path(home, relative.parent) / relative.name
        kind = stat.S_IFMT(source.lstat().st_mode)
        require(stat.S_IFMT(target.lstat().st_mode) == kind and _owner(target) == (501, 20), 'home metadata mismatch')
        _transfer_attrs(source, target, write)
        if not write and str(relative) not in (account.GLOBAL, '.skipbuddy', INPUT if region == 'zh_CN' else ''):
            if kind == stat.S_IFREG:
                _compare(source, target)
            elif kind == stat.S_IFLNK:
                require(os.readlink(source) == os.readlink(target), 'home symlink mismatch')


def _data(system, data, record, region, write):
    _roots(data, system, write=write)
    _validate(record, region)
    _nonempty(system, 'sbin/launchd')
    template = _path(system, account.TEMPLATE)
    clean._account_records(template, False)
    directories = (*_firmlinks(system), *RUNTIME, *STICKY)
    originals = _originals(template, region) if record is not None else {}
    replaced = {account.GLOBAL, *GROUPS, SETUP} if record is not None else set()
    if record is not None and region == 'zh_CN':
        replaced.add(ZONE)
    _mirror(template, data, write=write, changed=() if write else replaced,
            additions=() if write else _additions(directories, record, region, originals))
    for relative in directories:
        child = _path(data, relative, mkdir=write)
        require(child.is_dir(), 'missing Data directory')
        if relative in STICKY:
            if write:
                child.chmod(0o1777)
            require(stat.S_IMODE(child.stat().st_mode) == 0o1777, 'missing sticky bit')
    if write and record is not None:
        clean._account_records(data, False)
        _install_account(template, data, record, region)
    clean._account_records(data, record is not None)
    if record is not None:
        _check_account(template, data, record, region, write, originals)


def populate_data(system, data, record, region):
    """Copy the full Data template. Use None for a clean, unpersonalized Data."""
    with _private('无法填充新建 Data 卷'):
        _data(Path(system), Path(data), record, region, True)


def verify_data(system, data, record, region):
    with _private('新建 Data 卷回读失败'):
        _data(Path(system), Path(data), record, region, False)


def populate_preboot(system_os, app, preboot):
    with _private('无法填充新建 Preboot 卷'):
        _preboot(Path(system_os), Path(app), Path(preboot), True)


def verify_preboot(system_os, app, preboot):
    with _private('新建 Preboot 卷回读失败'):
        _preboot(Path(system_os), Path(app), Path(preboot), False)
