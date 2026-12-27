# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic volume roots only. Never mount, chown or set real xattrs."""
from contextlib import redirect_stderr, redirect_stdout
import errno
import io
import os
from pathlib import Path
import plistlib
import stat
import tempfile
import unittest
from unittest.mock import patch

import iceland_account as account
import iceland_volume_files as files


def put(path, contents):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(contents if isinstance(contents, bytes) else plistlib.dumps(contents))
    return path


class VolumeFiles(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.system, self.data, self.os, self.app, self.pre = [
            self.base / name for name in ('system', 'data', 'os', 'app', 'pre')]
        self.data.mkdir()
        self.pre.mkdir()
        self.template = self.system / account.TEMPLATE
        self.name = 'fixture'
        self.record = account._record(self.name, 'synthetic only')
        self.db = self.template / account.DEFAULT
        put(self.db / 'users/root.plist', {'name': ['root'], 'uid': ['0']})
        for group in ('admin', 'staff'):
            put(self.db / f'groups/{group}.plist', {'users': ['root']})
        self.launchd = put(self.system / 'sbin/launchd', b'launchd')
        self.links = put(self.system / 'usr/share/firmlinks', b'# firmlinks\n/Applications\tLocal/Apps\n/NotHere\tAbsent\n')
        (self.system / 'Applications').mkdir()
        self.bundle = put(self.template / 'Library/Apple/bundle', b'original')
        self.bundle.chmod(0o4750)
        self.bundle.with_name('link').symlink_to('/outside/file')
        self.user = self.template / 'Library/User Template'
        put(self.user / 'Non_localized/Desktop/.localized', b'')
        for language in ('English', 'zh_CN'):
            put(self.user / (language + '.lproj/Documents/help'), language.encode())
        put(self.template / account.GLOBAL, {'original': True})
        self.dyld = self.os / 'System/Library/dyld'
        self.cache = put(self.dyld / 'dyld_shared_cache_arm64e', b'cache')
        self.safari = put(self.app / 'System/Applications/Safari.app/Contents/MacOS/Safari', b'app')
        self.owners = {self.bundle: (18, 20)}
        self.attrs = {self.bundle: {'osx.example': b'copy', 'trusted.unrelated': b'drop',
                                    'osx.com.apple.decmpfs': b'compressed',
                                    'osx.com.apple.ResourceFork': b'resource',
                                    'osx.com.apple.fs.symlink': b'raw',
                                    'osx.com.apple.fs.firmlink': b'raw',
                                    account.ARCHIVE_ATTR: (0x80001).to_bytes(4, 'little')}}
        for module, operation, replacement in (
            (files, '_owner', lambda path: self.owners.get(path, (0, 0))),
            (os, 'lchown', self.owner), (os, 'chown', self.owner),
            (os, 'listxattr', self.list_attrs), (os, 'getxattr', self.get_attr), (os, 'setxattr', self.set_attr)
        ):
            mock = patch.object(module, operation, replacement, create=True)
            mock.start()
            self.addCleanup(mock.stop)

    def owner(self, path, uid, gid, *, follow_symlinks=True):
        self.assertTrue(path.is_relative_to(self.data) or path.is_relative_to(self.pre))
        self.owners[path] = (uid, gid)

    def list_attrs(self, path, *, follow_symlinks):
        self.assertFalse(follow_symlinks)
        return list(self.attrs.get(path, {}))

    def get_attr(self, path, key, *, follow_symlinks):
        self.assertFalse(follow_symlinks)
        try:
            return self.attrs[path][key]
        except KeyError:
            raise OSError(errno.ENODATA, 'absent')

    def set_attr(self, path, key, data, *, follow_symlinks):
        self.assertFalse(follow_symlinks)
        self.assertTrue(path.is_relative_to(self.data) or path.is_relative_to(self.pre))
        self.attrs.setdefault(path, {})[key] = data

    def test_template_is_fully_copied_with_apfs_metadata(self):
        args = self.system, self.data, None, 'en_US'
        files.populate_data(*args)
        files.verify_data(*args)
        target = self.data / 'Library/Apple/bundle'
        self.assertTrue((self.data / 'Local/Apps').is_dir())
        self.assertFalse((self.data / 'Absent').exists())
        self.assertFalse(target.parent.is_symlink() or target.is_symlink())
        self.assertEqual(target.read_bytes(), b'original')
        self.assertEqual(os.readlink(target.with_name('link')), '/outside/file')
        self.assertEqual(self.owners[target], (18, 20))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o4750)
        self.assertEqual(self.attrs[target], {'osx.example': b'copy', account.ARCHIVE_ATTR: b'\1\0\10\0'})
        self.assertFalse((self.data / 'private/var/db/.AppleSetupDone').exists())
        for name in ('private/var/tmp', 'private/tmp', 'Volumes'):
            self.assertEqual(stat.S_IMODE((self.data / name).stat().st_mode), 0o1777)
        self.attrs[target]['osx.example'] = b'wrong'
        with self.assertRaises(ValueError):
            files.verify_data(*args)

    def test_personalized_and_checked_after_remount(self):
        args = self.system, self.data, self.record, 'zh_CN'
        self.attrs[self.template / account.GLOBAL] = {'osx.sample': b'original'}
        self.attrs[self.user / 'zh_CN.lproj/Documents/help'] = {'osx.sample': b'user'}
        files.populate_data(*args)
        files.verify_data(*args)
        home = self.data / 'Users' / self.name
        self.assertEqual(self.owners[home], (501, 20))
        self.assertEqual((home / 'Documents/help').read_bytes(), b'zh_CN')
        self.assertEqual(self.attrs[home / 'Documents/help']['osx.sample'], b'user')
        self.assertEqual(self.attrs[self.data / account.GLOBAL]['osx.sample'], b'original')
        self.assertIn('Asia/Shanghai', os.readlink(self.data / 'private/etc/localtime'))
        for base in (home, self.data):
            self.assertEqual(account._read(base / account.GLOBAL)['AppleLocale'], 'zh_CN')
        entry = self.data / account.DEFAULT / 'users' / (self.name + '.plist')
        self.assertEqual(account._read(entry), self.record)
        self.assertEqual(self.owners[entry], (0, 0))
        self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
        self.assertFalse((self.db / 'users' / entry.name).exists())
        entry.chmod(0o644)
        with self.assertRaises(ValueError):
            files.verify_data(*args)

    def test_invalid_account_errors_are_private(self):
        stream = io.StringIO()
        with redirect_stdout(stream), redirect_stderr(stream):
            for update in ({'name': ['../fixture']}, {'home': ['/tmp/fixture']}, {'uid': ['0']},
                           {'ShadowHashData': []}, {'generateduid': ['bad']}, {'password': 'sensitive'}):
                with self.assertRaises(ValueError) as caught:
                    files.populate_data(self.system, self.data, {**self.record, **update}, 'zh_CN')
                self.assertNotRegex(str(caught.exception), 'fixture|sensitive')
                self.assertFalse(any(self.data.iterdir()))
            with patch.object(account, '_home', side_effect=OSError('private fixture')):
                with self.assertRaises(ValueError) as caught:
                    files.populate_data(self.system, self.data, self.record, 'en_US')
            self.assertNotIn('fixture', str(caught.exception))
        self.assertEqual(stream.getvalue(), '')

    def test_readback_requires_original_members_and_localized_contents(self):
        args = self.system, self.data, self.record, 'zh_CN'
        files.populate_data(*args)
        group = self.data / account.DEFAULT / 'groups/staff.plist'
        before = group.read_bytes()
        changed = account._read(group)
        changed['users'].remove('root')
        put(group, changed)
        with self.assertRaises(ValueError):
            files.verify_data(*args)
        group.write_bytes(before)
        help_file = self.data / 'Users' / self.name / 'Documents/help'
        help_file.write_bytes(b'wrong')
        with self.assertRaises(ValueError):
            files.verify_data(*args)

    def test_readback_requires_original_preferences_and_private_ownership(self):
        args = self.system, self.data, self.record, 'zh_CN'
        files.populate_data(*args)
        prefs = self.data / account.GLOBAL
        original = prefs.read_bytes()
        values = account._read(prefs)
        values.pop('original')
        put(prefs, values)
        with self.assertRaises(ValueError):
            files.verify_data(*args)
        prefs.write_bytes(original)
        self.owners[self.data / 'Users' / self.name / account.GLOBAL] = (0, 0)
        with self.assertRaises(ValueError):
            files.verify_data(*args)

    def test_readback_rejects_unexpected_files(self):
        args = self.system, self.data, self.record, 'en_US'
        files.populate_data(*args)
        for folder in ('Library', 'private/var/run', 'Users/fixture/Library', 'Local/Apps'):
            extra = self.data / folder / 'extra'
            extra.write_bytes(b'extra')
            with self.assertRaises(ValueError):
                files.verify_data(*args)
            extra.unlink()
        files.verify_data(*args)

    def test_readback_rejects_tampered_symlink_and_checks_only_inside_volume(self):
        args = self.os, self.app, self.pre
        files.populate_preboot(*args)
        old = self.pre / 'Cryptexes/App'
        old.rename(self.pre / 'saved')
        old.symlink_to(self.app)
        with self.assertRaises(ValueError):
            files.verify_preboot(*args)

    def test_no_implicit_overwrite_alias_or_follow(self):
        args = self.system, self.data, self.record, 'en_US'
        files.populate_data(*args)
        files.verify_data(*args)
        home = self.data / 'Users' / self.name
        self.assertEqual((home / 'Documents/help').read_bytes(), b'English')
        with self.assertRaises(ValueError):
            files.populate_data(*args)
        target = self.system / 'empty'
        target.mkdir()
        alias = self.base / 'alias'
        alias.symlink_to(self.pre)
        for unsafe in (self.system, target, alias):
            with self.assertRaises(ValueError):
                files.populate_data(self.system, unsafe, None, 'en_US')
        self.assertFalse(any(self.pre.iterdir()) or any(target.iterdir()))
        (self.data / 'Library/Apple/bundle').unlink()
        (self.data / 'Library/Apple/bundle').symlink_to(self.bundle)
        with self.assertRaises(ValueError):
            files.verify_data(*args)

    def test_bad_firmlink_targets_and_incomplete_template(self):
        for row in (b'bad', b'/Applications\t../outside', b'/Applications\t/tmp', b'/Applications\t'):
            self.links.write_bytes(row)
            with self.assertRaises(ValueError):
                files.populate_data(self.system, self.data, None, 'zh_CN')
            self.assertFalse(any(self.data.iterdir()))
        self.links.write_bytes(b'/Applications\tLocal/Apps')
        self.launchd.unlink()
        with self.assertRaises(ValueError):
            files.populate_data(self.system, self.data, None, 'zh_CN')
        self.launchd.write_bytes(b'launchd')
        (self.template / 'Local').symlink_to(self.pre)
        with self.assertRaises(ValueError):
            files.populate_data(self.system, self.data, None, 'zh_CN')
        self.assertFalse(any(self.pre.iterdir()))

    def test_reject_malformed_flags_and_special_files(self):
        self.attrs[self.bundle][account.ARCHIVE_ATTR] = bytes([0x20, 0, 0, 0])
        with self.assertRaises(ValueError):
            files.populate_data(self.system, self.data, None, 'en_US')
        os.mkfifo(self.cache.with_name('pipe'))
        with self.assertRaises(ValueError):
            files.populate_preboot(self.os, self.app, self.pre)

    def test_both_cryptexes_filter_only_os_caches_and_check_contents(self):
        args = self.os, self.app, self.pre
        for name in ('dyld_shared_cache_x86_64.1', 'aot_shared_cache_x86_64'):
            put(self.dyld / name, b'omit')
        app_relative = 'System/Library/dyld/aot_shared_cache_test'
        put(self.app / app_relative, b'keep')
        os.link(self.cache, self.cache.with_name('other'))
        self.attrs[self.safari] = {'osx.example': b'app'}
        files.populate_preboot(*args)
        files.verify_preboot(*args)
        dyld = self.pre / 'Cryptexes/OS/System/Library/dyld'
        self.assertEqual({p.name for p in dyld.iterdir()}, {self.cache.name, 'other'})
        self.assertTrue((dyld / 'other').samefile(dyld / self.cache.name))
        self.assertEqual((self.pre / 'Cryptexes/App' / app_relative).read_bytes(), b'keep')
        self.assertEqual(self.attrs[self.pre / 'Cryptexes/App' / self.safari.relative_to(self.app)],
                         {'osx.example': b'app'})
        with self.assertRaises(ValueError):
            files.populate_preboot(*args)
        (dyld / self.cache.name).write_bytes(b'wrong')
        with self.assertRaises(ValueError):
            files.verify_preboot(*args)
        self.assertEqual(self.cache.read_bytes(), b'cache')

    def test_preboot_requires_both_sources(self):
        for path in (self.cache, self.safari):
            contents = path.read_bytes()
            path.unlink()
            with self.assertRaises(ValueError):
                files.populate_preboot(self.os, self.app, self.pre)
            self.assertFalse(any(self.pre.iterdir()))
            path.write_bytes(contents)


if __name__ == '__main__':
    unittest.main()
