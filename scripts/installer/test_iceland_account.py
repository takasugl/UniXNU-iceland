# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline fixtures only. No devices, APFS mounts or credentials."""
from contextlib import nullcontext
import errno
import hashlib
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import iceland_account as account
import iceland_clean as clean
import iceland_layout as layout
import iceland_local as local
from linux import apfs_tools
from test_iceland_clean import seed


def put(path, contents):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(contents if isinstance(contents, bytes) else plistlib.dumps(contents))


class AccountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.os = self.work / 'os'
        self.data = self.work / 'data'
        self.data.mkdir()
        self.template = self.os / 'System/Library/Templates/Data'
        self.default = 'private/var/db/dslocal/nodes/Default'
        put(self.os / 'sbin/launchd', b'launchd')
        put(self.os / 'usr/share/firmlinks', b'/Applications\tApplications\n')
        (self.os / 'Applications').mkdir()
        for group in ('admin', 'staff'):
            put(self.template / self.default / f'groups/{group}.plist', {'users': ['root']})
        put(self.template / self.default / 'users/root.plist', {'name': ['root'], 'uid': ['0']})
        put(self.template / 'Library/Apple/bundle', b'signed')
        put(self.template / 'Library/ReadOnly/file', b'original')
        put(self.template / 'Library/Preferences/.GlobalPreferences.plist', {'original': True})
        put(self.template / 'Library/User Template/Non_localized/Desktop/.localized', b'')
        for template in ('English', 'zh_CN'):
            put(self.template / f'Library/User Template/{template}.lproj/Documents/help', template.encode())
        self.secret = 'fixture 字符! $ '
        self.record = account._record('fixture', self.secret)
        self.home = self.data / 'Users/fixture'
        self.flags = {}
        self.writes = []
        for op, handler in (('getxattr', self.read_flags), ('setxattr', self.write_flags)):
            mock = patch.object(account.os, op, create=True, side_effect=handler)
            mock.start()
            self.addCleanup(mock.stop)

    def read_flags(self, path, key, *, follow_symlinks):
        self.assertEqual(key, 'trusted.apfs.archive_flags')
        self.assertFalse(follow_symlinks or path.is_symlink())
        if path not in self.flags:
            raise OSError(errno.ENODATA, 'no flags')
        return self.flags[path]

    def write_flags(self, path, key, value, *, follow_symlinks):
        self.assertEqual(key, 'trusted.apfs.archive_flags')
        self.assertFalse(follow_symlinks or path.is_symlink())
        self.assertTrue(path.is_relative_to(self.data))
        self.writes.append(path)
        self.flags[path] = value

    def populate(self, region='zh_CN'):
        # Numeric owner changes require the Linux installer. Never chown on this host.
        with patch.object(account.os, 'chown'), patch.object(account.os, 'lchown'):
            account._populate(self.os, self.data, self.record, region)

    def test_validate_before_mount(self):
        for name in ('root', 'shared', 'daemon', 'nobody', 'www', 'bad/name', '..', '', '1x', 'z'*33, None):
            with self.assertRaises(ValueError):
                account.validate(name, self.secret, 'zh_CN')
        for password in (None, '', 'bad\x00input', 'bad\ninput', 'bad\rinput', '\ud800'):
            with self.assertRaises(ValueError) as exc:
                account.validate('admin', password, 'en_US')
            self.assertNotIn('input', str(exc.exception))
        with self.assertRaises(ValueError):
            account.validate('admin', self.secret, 'other')
        account.validate('a-__' + 'x'*28, self.secret, 'en_US')

    def test_shadow_record_and_salt(self):
        first = self.record
        second = account._record('fixture', self.secret)
        self.assertNotEqual(first['generateduid'], second['generateduid'])
        self.assertNotEqual(first['ShadowHashData'], second['ShadowHashData'])
        self.assertNotIn(self.secret.encode(), plistlib.dumps(first, fmt=plistlib.FMT_BINARY))
        shadow = plistlib.loads(first['ShadowHashData'][0])['SALTED-SHA512-PBKDF2']
        self.assertEqual(len(shadow['salt']), 32)
        self.assertGreaterEqual(shadow['iterations'], 50000)
        self.assertEqual(shadow['entropy'], hashlib.pbkdf2_hmac(
            'sha512', self.secret.encode(), shadow['salt'], shadow['iterations'], 128))

    def test_personalized_template_and_language(self):
        self.populate()
        clean._account_records(self.data, True)
        self.assertTrue((self.data / 'Applications').is_dir())
        self.assertTrue((self.data / 'private/var/tmp').is_dir())
        self.assertEqual((self.data / 'private/tmp').stat().st_mode & 0o7777, 0o1777)
        for path in ('Library/Apple', 'Library/ReadOnly/file'):
            self.assertEqual(os.readlink(self.data / path), '/System/Library/Templates/Data/' + path)
        self.assertEqual((self.home / 'Documents/help').read_bytes(), b'zh_CN')
        self.assertEqual((self.home / 'Documents').stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.home.stat().st_mode & 0o777, 0o750)
        user = self.data / self.default / 'users/fixture.plist'
        self.assertEqual(user.stat().st_mode & 0o777, 0o600)
        self.assertEqual(plistlib.loads(user.read_bytes()), self.record)
        members = plistlib.loads((user.parent.parent / 'groups/admin.plist').read_bytes())
        self.assertEqual(members['users'], ['root', 'fixture'])
        for point in (self.data, self.home):
            prefs = plistlib.loads((point / 'Library/Preferences/.GlobalPreferences.plist').read_bytes())
            self.assertEqual(prefs['AppleLanguages'][0], 'zh-Hans-CN')
            self.assertEqual(prefs['AppleLocale'], 'zh_CN')
        self.assertTrue(plistlib.loads(
            (self.data / 'Library/Preferences/.GlobalPreferences.plist').read_bytes())['original'])
        self.assertIn('Asia/Shanghai', os.readlink(self.data / 'private/etc/localtime'))
        self.assertFalse((self.data / 'private/etc/kcpassword').exists())
        self.assertFalse((self.template / self.default / 'users/fixture.plist').exists())

    def test_english_fallback_and_preserve_original_preferences(self):
        self.populate('en_US')
        self.assertEqual((self.home / 'Documents/help').read_bytes(), b'English')
        self.assertFalse(os.path.lexists(self.data / 'private/etc/localtime'))
        global_prefs = plistlib.loads((self.home / 'Library/Preferences/.GlobalPreferences.plist').read_bytes())
        self.assertEqual(global_prefs['AppleLanguages'], ['en-US'])

    def test_preserve_archive_flags_for_real_files_directories_and_updated_preferences(self):
        # Include all five Darwin flags exposed by the pinned APFS module.
        marked = {'private': 0x00080000, self.default + '/users/root.plist': 0x00100000,
                  'Library/Preferences/.GlobalPreferences.plist': 0x8081}
        for relative, flags in marked.items():
            self.flags[self.template / relative] = struct.pack('<I', flags)
        # These become links into the system template. Never set attributes through them.
        for relative in ('Library/Apple', 'Library/ReadOnly/file'):
            self.flags[self.template / relative] = struct.pack('<I', 1)
        self.populate()
        self.assertEqual(set(self.writes), {self.data / p for p in marked})
        for relative in marked:
            self.assertEqual(self.flags[self.data / relative], self.flags[self.template / relative])
        # _put replaces the inherited preferences file when it sets the locale.
        self.assertEqual(self.writes.count(self.data / 'Library/Preferences/.GlobalPreferences.plist'), 2)

    def test_never_copy_unknown_or_malformed_archive_flags(self):
        for raw in (b'', b'abc', struct.pack('<I', 0x20), bytes(5)):
            self.flags[self.template / 'private'] = raw
            with self.assertRaises(ValueError):
                self.populate()
            self.assertFalse(self.writes)
            self.data = Path(tempfile.mkdtemp(dir=self.work))

    def test_archive_flags_io_failures_abort_copy(self):
        for err in (errno.EIO, errno.EOPNOTSUPP, errno.EACCES):
            with patch.object(account.os, 'getxattr', side_effect=OSError(err, 'flags not readable')):
                with self.assertRaises(OSError):
                    self.populate()
            self.data = Path(tempfile.mkdtemp(dir=self.work))
        self.flags[self.template / 'private'] = struct.pack('<I', 1)
        with patch.object(account.os, 'setxattr'):
            with self.assertRaises((OSError, ValueError)):
                self.populate()

    def test_reject_existing_account_alias(self):
        put(self.template / self.default / 'users/another.plist', {'uid': ['41'], 'name': ['another', 'fixture']})
        with self.assertRaises(ValueError):
            self.populate()

    def test_reject_auto_login(self):
        put(self.template / 'private/etc/kcpassword', b'forbidden')
        with self.assertRaises(ValueError):
            self.populate()

    def test_template_symlink_cannot_write_outside_image(self):
        outside = self.work / 'outside'
        outside.mkdir()
        (self.template / 'Users').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.populate()
        self.assertEqual(list(outside.iterdir()), [])

    def test_reject_corrupt_or_missing_templates(self):
        (self.os / 'sbin/launchd').unlink()
        with self.assertRaises((ValueError, OSError)):
            self.populate()
        self.assertFalse((self.data / 'private/var/db/.AppleSetupDone').exists())

    def test_block_and_backing_file_barriers_follow_unmount(self):
        fixture = self.os / 'sbin/launchd'
        fixture.write_bytes(bytes(4096))
        file = fixture.stat()
        node = Path('/dev/loop8')
        dev = os.makedev(7, 8)
        block = type('Device', (), dict(st_mode=0o060000, st_rdev=dev))
        for ro, fault in [(True, None), (False, None), (False, 432), (False, 431)]:
            events = []
            info = local.INFO.pack(file.st_dev, file.st_ino, file.st_rdev, 0, 4096,
                                   8, 0, 0, local.AUTOCLEAR | int(ro))
            def sync(fd):
                events.append(('sync', fd))
                if fd == fault:
                    raise OSError(errno.EIO, 'barrier failed')

            with patch.object(local, '_unused', return_value=(node, dev)), patch.object(
                    account.os, 'open', side_effect=[431, 432]), patch.object(
                    account.os, 'fstat', side_effect=[file, block]), patch.object(
                    account.os, 'close', side_effect=lambda fd: events.append(('close', fd))), patch.object(
                    account.fcntl, 'ioctl', side_effect=[0, info, struct.pack('<Q', 4096)]), patch.object(
                    account.os, 'fsync', side_effect=sync), patch.object(account, '_await_release'):
                with self.assertRaises(OSError) if fault else nullcontext():
                    with account._loop(fixture, 0, 4096, readonly=ro):
                        events.append('unmounted')
            syncs = [] if ro else [('sync', 432)]
            if not ro and fault != 432:
                syncs.append(('sync', 431))
            self.assertEqual(events, ['unmounted', *syncs, ('close', 432), ('close', 431)])

    def test_mount_failure_closes_loop_without_detaching_outer_device(self):
        fixture = self.os / 'sbin/launchd'
        first, count = 4 << 10, 8 << 10
        fixture.write_bytes(bytes(first + count))
        fake = Path('/dev/loop8')
        dev = os.makedev(7, 8)
        source = fixture.stat()
        info = local.INFO.pack(source.st_dev, source.st_ino, source.st_rdev, first, count,
                               8, 0, 0, local.AUTOCLEAR | 1)
        # Simulate only the Linux loop device, without opening any /dev entry.
        opened = []
        def fake_open(path, flags):
            self.assertIn(path, [fixture, fake])
            opened.append((path, flags))
            return 431 if path == fixture else 432
        def fake_stat(fd):
            if fd == 431:
                return source
            return type('Device', (), dict(st_mode=0o060000, st_rdev=dev))
        def ioctl(fd, command, arg):
            self.assertEqual(fd, 432)
            if command == local.LOOP_CONFIGURE:
                self.assertEqual(struct.unpack_from('<II', arg), (431, layout.BLOCK))
                self.assertEqual(local.INFO.unpack_from(arg, 8)[3:5], (first, count))
                self.assertEqual(local.INFO.unpack_from(arg, 8)[-1], local.AUTOCLEAR | 1)
                return 0
            return {local.LOOP_GET_STATUS64: info, 0x80081272: struct.pack('<Q', count)}[command]
        with patch.object(local, '_unused', return_value=(fake, dev)), patch.object(
                account.os, 'open', fake_open), patch.object(account.os, 'fstat', fake_stat), patch.object(
                account.os, 'close') as close, patch.object(account.fcntl, 'ioctl', ioctl), patch.object(
                account, '_run', side_effect=ValueError('mount failed')) as run:
            with self.assertRaisesRegex(ValueError, 'mount failed'):
                with account._loop(fixture, first, count, readonly=True) as device:
                    with account._mount(device, self.work / 'point', readonly=True):
                        self.fail('mount succeeded')
        self.assertFalse(opened[0][1] & os.O_RDWR)
        self.assertIn('ro,', ' '.join(map(str, run.call_args.args)))
        self.assertEqual(sorted(row.args[0] for row in close.call_args_list), [431, 432])

    def test_wait_for_autoclear_without_detaching(self):
        node = Path('/dev/loop13')
        with patch.object(Path, 'exists', side_effect=[True, True, False]), \
                patch.object(account.time, 'sleep') as pause:
            account._await_release(node)
            self.assertEqual(pause.call_count, 2)
        with patch.object(Path, 'exists', return_value=True), patch.object(account.time, 'sleep'), \
                self.assertRaisesRegex(ValueError, 'still in use'):
            account._await_release(node)

    def test_non_loop_device_never_configured(self):
        source = self.work / 'file'
        source.write_bytes(bytes(4096))
        fake = self.work / 'loop2'
        fake.touch()
        with patch.object(local, '_unused', return_value=(fake, os.makedev(7, 2))), patch.object(
                account.fcntl, 'ioctl') as ioctl:
            with self.assertRaises(ValueError):
                with account._loop(source, 0, 4096, readonly=True):
                    self.fail('not a block device')
            ioctl.assert_not_called()

    def test_strict_readback_rejects_missing_and_changed_pages(self):
        raw = self.work / 'file'
        raw.write_bytes(b'a' * 4096 + bytes(4096) + b'b' * 4096)
        dbr = self.work / 'personal.dbr'
        layout.packed.pack(raw, dbr)
        with patch.object(layout, 'DATA_BYTES', raw.stat().st_size):
            account._verify_pack(raw, dbr.read_bytes())
            with self.assertRaises(ValueError):
                account._verify_pack(raw, dbr.read_bytes()[:-1] + b'c')
            raw.write_bytes(b'a' * (3 * 4096))
            with self.assertRaises(ValueError):
                account._verify_pack(raw, dbr.read_bytes())
            with patch.object(account.os, 'lseek', side_effect=OSError(5, 'I/O failure')):
                with self.assertRaises(OSError):
                    account._verify_pack(raw, dbr.read_bytes())

    def test_absolute_path_in_template_is_rejected(self):
        for path in ('//tmp/outside', '/tmp/outside', 'Library/../../outside'):
            with self.assertRaises(ValueError):
                account._path(self.data, path)

    def test_bad_root_or_seed_never_invokes_worker(self):
        put(self.work / 'ROOT.img', b'invalid')
        with patch.object(account, 'preflight'), patch.object(account, '_run') as run:
            for base in (b'broken', seed(1)):
                with self.assertRaises(ValueError):
                    account.prepare(self.work, base, 'fixture', self.secret, 'zh_CN', self.fail)
            run.assert_not_called()

    def test_worker_uses_private_namespace_and_hash_only(self):
        status = []
        def worker(*args, **kwargs):
            self.assertEqual(args[:4], (account.UNSHARE, '--mount', '--propagation', 'private'))
            self.assertNotIn('fixture', str(args))
            self.assertNotIn(self.secret, str(kwargs))
            self.assertNotIn(self.secret.encode(), kwargs['input'])
            self.assertIn('ShadowHashData', plistlib.loads(kwargs['input'])['record'])
            self.assertEqual(Path(kwargs['cwd']).stat().st_mode & 0o777, 0o700)
            (Path(kwargs['cwd']) / 'personal.dbr').write_bytes(seed(2))
        base = seed(1)
        with patch.object(account, 'preflight') as preflight, patch.object(clean, 'verify_root'), patch.object(
                account, '_run', side_effect=worker):
            meta, present = account.prepare(self.work, base, 'fixture', self.secret, 'zh_CN', status.append)
            preflight.assert_called_once_with(workspace=True)
        clean.validate(base, clean.root_header(), meta, present)
        self.assertTrue(status)
        self.assertNotIn('fixture', repr(status))
        self.assertNotIn(self.secret, repr(status))
        self.assertFalse(any(p.name.startswith('.account-') for p in self.work.iterdir()))

    def test_worker_error_suppresses_output_and_cleans_workspace(self):
        error = subprocess.CalledProcessError(1, ['child'], stderr=b'private data')
        with patch.object(account, 'preflight'), patch.object(clean, 'verify_root'), patch.object(
                account.subprocess, 'run', side_effect=error):
            with self.assertRaises(ValueError) as failed:
                account.prepare(self.work, seed(1), 'fixture', self.secret, 'zh_CN', lambda text: None)
        self.assertNotIn('private data', str(failed.exception))
        self.assertFalse(any(p.name.startswith('.account-') for p in self.work.iterdir()))

    def test_native_check_failure_prevents_packing(self):
        def run(tool, *args):
            if tool == account.APFSCK:
                self.assertEqual(args, ('-c', 'data-ro'))
                raise ValueError('apfsck failed')
            self.assertEqual(tool, account.MKAPFS)
            self.assertEqual(args, ('-L', 'Data', '-u', clean.VOLUME_UUID, self.work / 'Data.raw'))
        with patch.object(layout, 'DATA_BYTES', 16 * 4096), patch.object(
                account, '_run', side_effect=run), patch.object(account, '_loop', side_effect=[
                    nullcontext('system'), nullcontext('data-rw'), nullcontext('data-ro')]) as loop, patch.object(
                account, '_mount', side_effect=[nullcontext(self.os), nullcontext(self.data)]) as mount, patch.object(
                account, '_populate') as populate, patch.object(layout.packed, 'pack') as pack:
            with self.assertRaisesRegex(ValueError, 'apfsck failed'):
                account._assemble(self.work, self.record, 'zh_CN')
            self.assertEqual(loop.call_args_list[0].args,
                             (self.work.parent / 'ROOT.img', clean.MIB, clean.WINDOWS[0][2]))
            self.assertEqual([c.kwargs['readonly'] for c in loop.call_args_list], [True, False, True])
            self.assertEqual([c.kwargs['readonly'] for c in mount.call_args_list], [True, False])
            populate.assert_called_once_with(self.os, self.data, self.record, 'zh_CN')
            pack.assert_not_called()

    def test_preflight_reserves_three_idle_loops_before_confirm_and_two_after_ext4(self):
        free = [(Path('/dev/loop' + str(i)), os.makedev(7, i)) for i in (2, 6)]
        with patch.object(account.sys, 'platform', 'linux'), patch.object(
                account.fresh, 'armed', return_value=True), patch.object(
                Path, 'read_bytes', return_value=b'OPD2513-online-v1'), patch.object(
                Path, 'read_text', return_value='apfs\n'), patch.object(
                account, 'check_tools'), patch.object(account, '_run') as run, patch.object(
                local, 'free_loops', side_effect=lambda: iter(free)), patch.object(account.fcntl, 'ioctl') as ioctl:
            with self.assertRaisesRegex(ValueError, 'APFS'):
                account.preflight()
            run.assert_not_called()
            account.preflight(workspace=True)
            free.append((Path('/dev/loop7'), os.makedev(7, 7)))
            account.preflight()
            del free[1:]
            with self.assertRaisesRegex(ValueError, 'APFS'):
                account.preflight(workspace=True)
            ioctl.assert_not_called()

    def test_tool_check_runs_only_user_space_version_probes(self):
        module = self.work / 'apfs.ko'
        module.write_bytes(b'fixture')
        def version(argv, **kw):
            tool, flag = argv
            self.assertIn(flag, ('-v', '--version'))
            if tool == account.UNSHARE:
                return subprocess.CompletedProcess(argv, 0, stdout=b'unshare from util-linux')
            return subprocess.CompletedProcess(argv, 0, stdout=Path(tool).name.encode() + b' 1bd1c1c2\n')
        with patch.object(account, 'MODULE', module), patch.object(Path, 'is_file', return_value=True), patch.object(
                account.os, 'access', return_value=True), patch.object(
                account.subprocess, 'run', side_effect=version) as run, patch.object(account.fcntl, 'ioctl') as ioctl:
            account.check_tools()
            self.assertEqual({row.args[0][0] for row in run.call_args_list},
                             {account.UNSHARE, account.MKAPFS, account.APFSCK})
            ioctl.assert_not_called()
            for tool in (account.MKAPFS, account.APFSCK):
                for status, output in ((1, b'- unknown git commit id'), (1, b'1bd1c1c2'), (0, b'1bd1c1c3')):
                    def wrong_version(argv, **kw):
                        if argv[0] == tool:
                            text = Path(tool).name.encode() + b' ' + output
                            return subprocess.CompletedProcess(argv, status, stdout=text)
                        return version(argv, **kw)
                    run.side_effect = wrong_version
                    with self.assertRaises(ValueError):
                        account.check_tools()
            run.side_effect = None
            run.return_value = subprocess.CompletedProcess([], 0, stdout=b'wrong')
            with self.assertRaises(ValueError):
                account.check_tools()

    def test_builder_requires_pinned_inputs(self):
        path = self.work / 'untrusted.tar.gz'
        path.write_bytes(b'bad')
        with self.assertRaises(ValueError):
            apfs_tools.checked(path, '0' * 64)
        with self.assertRaises(ValueError):
            apfs_tools.checked(self.os, '0' * 64)
        link = self.work / 'link'
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            apfs_tools.checked(link, hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
