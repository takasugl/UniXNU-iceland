# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests in isolated throwaway repositories. No host hooks or remote services."""
import base64
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / 'tools/source_guard.py'
ZERO = '0' * 40


class SourceGuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0',
                        GIT_AUTHOR_NAME='Fixture', GIT_COMMITTER_NAME='Fixture',
                        GIT_AUTHOR_EMAIL='test@example.invalid', GIT_COMMITTER_EMAIL='test@example.invalid')
        self.git('init', '-q', '--template=', '--object-format=sha1')
        self.stage('src/驱动.cpp', b'int f() { return 0; }\n')
        self.base = self.commit()

    def call(self, *args, data=None, ok=True):
        p = subprocess.run(args, input=data, capture_output=True, cwd=self.repo, env=self.env)
        self.assertEqual(p.returncode == 0, ok, (args[:3], p.returncode, p.stdout[:200], p.stderr[:200]))
        return p.stdout + p.stderr

    def git(self, *args, **kw):
        return self.call('git', *args, **kw).strip()

    def guard(self, *args, **kw):
        return self.call(sys.executable, '-I', '-B', GUARD, *args, **kw)

    def stage(self, name, content):
        path = self.repo / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(content)
        self.git('add', '-f', '--', name)
        return path

    def commit(self):
        self.git('commit', '-qm', 'test')
        return self.git('rev-parse', 'HEAD').decode()

    def test_legal_sources_and_hooks_check_themselves(self):
        for name in ('tools/source_guard.py', 'tools/test_source_guard.py',
                     '.githooks/pre-push', '.githooks/pre-commit', '.github/workflows/source-guard.yml'):
            # The first trusted policy revision predates the workflow that pins it.
            if name.endswith('.yml') and not (ROOT / name).exists():
                continue
            self.stage(name, (ROOT / name).read_bytes())
        for name in ('linux/init', 'Kconfig', 'Makefile', 'NOTICE', 'COPYING', 'configs/opd_defconfig',
                     'package/IcelandAdspFirmware.c', 'patches/series', 'docs/README.md', 'unixnu.lock'):
            self.stage(name, '# 已审核源码\n'.encode())
        self.stage('tools/Sample/Info.plist',
                   b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict/></plist>\n')
        self.guard('--staged')
        self.guard('--tree', self.commit())
        self.guard('--range', ZERO, 'HEAD')

    def test_only_staged_objects_matter(self):
        path = self.stage('note.md', b'clean\n')
        path.write_bytes(b'\xff\x00')
        self.guard()
        self.git('add', 'note.md')
        path.write_bytes(b'clean\n')
        self.assertIn(b'note.md', self.guard(ok=False))
        self.guard('--tree', 'HEAD')

    def test_block_artifacts_disguises_symlinks_and_private_names(self):
        for name in ('install/template.bin', 'resident.img', 'BOOT.IMG.txt', 'Apple.trustcache', 'root.ipsw',
                     'output.dmg.aea', 'kernelcache.release', 'kernel.macho', 'apple.mobileprovision',
                     'logs/session.txt', 'backup/note.md', 'out/a.py', 'firmware/device.txt',
                     'secrets.json', 'id_ed25519', 'sign.pem', 'auth.key', '.env.local', 'a.log',
                     'scripts/installer/uboot/loader.env', 'evidence/full-6subsys-v15-boot.log'):
            self.stage(name, b'pretend source\n')
        self.stage('tools/Sample/binary.plist', b'bplist00\x00\x01\x02')
        (self.repo / 'alias.md').symlink_to('note.md')
        self.git('add', 'alias.md')
        report = self.guard(ok=False)
        for name in self.git('diff', '--cached', '--name-only', '-z').split(b'\0'):
            if name:
                self.assertIn(name, report)
        self.assertNotIn(b'pretend source', report)

    def test_key_data_lfs_binary_patch_and_utf8_wrappers(self):
        sample = base64.b64encode(bytes(range(256)))
        data = [b'\0fake', b'\xfffake', b'\x01fake', b'\x7ffake', b'\x1bfake',
                b'-----BEGIN ' + b'OPENSSH PRIVATE KEY-----\nfixture\n',
                b'version https://' + b'git-lfs.github.com/spec/v1\noid sha256:' + b'0' * 64 + b'\nsize 1\n',
                b'GIT binary ' + b'patch\nliteral 44\n', b'code = "' + sample + b'"',
                b'\n'.join(sample[i:i+64] for i in range(0, len(sample), 64)),
                b'0x12, ' * 180, b'1234abcd' * 64, b'\\x01' * 150,
                b'api_' + b'key = "this-should-never-appear"', b'ghp_' + b'P' * 36,
                b'A' * ((1 << 20) + 1)]
        for n, blob in enumerate(data):
            self.stage(f'file-{n}.md', blob)
        report = self.guard(ok=False)
        for n in range(len(data)):
            self.assertIn(f'file-{n}.md'.encode(), report)
        self.assertNotIn(b'this-should-never-appear', report)
        self.assertNotIn(sample[:32], report)

    def test_intermediate_commit_removed_by_tip_and_new_branch(self):
        self.stage('hidden.img', b'only in history')
        bad = self.commit()
        self.git('rm', '-q', 'hidden.img')
        head = self.commit()
        self.guard('--tree', 'HEAD')
        self.assertIn(b'hidden.img', self.guard('--range', self.base, head, ok=False))
        self.assertIn(b'hidden.img', self.guard('--range', ZERO, 'HEAD', ok=False))
        self.guard('--range', bad, head)
        for remote in (self.base, ZERO):
            line = f'refs/heads/dev {head} refs/heads/dev {remote}\n'.encode()
            self.assertIn(b'hidden.img', self.guard('--pre-push', 'origin', data=line, ok=False))

    def test_history_on_merge_and_replacement_refs(self):
        self.git('checkout', '-qb', 'feature')
        self.stage('dump.ipsw', b'bad')
        bad = self.commit()
        self.git('rm', '-q', 'dump.ipsw')
        self.commit()
        self.git('checkout', '-q', '-')
        self.git('merge', '--no-ff', '-qm', 'merged', 'feature')
        self.git('replace', bad, self.base)
        self.assertIn(b'dump.ipsw', self.guard('--range', self.base, 'HEAD', ok=False))

    def test_reject_noncommits_push_deletions_and_malformed_input(self):
        blob = self.git('rev-parse', 'HEAD:src/驱动.cpp').decode()
        for data in (b'garbage\n', f'refs/tags/s {blob} refs/tags/s {ZERO}\n'.encode(),
                     f'x {ZERO}bad refs/heads/main {ZERO}\n'.encode()):
            self.guard('--pre-push', data=data, ok=False)
        self.guard('--pre-push', data=f'(delete) {ZERO} refs/heads/main {self.base}\n'.encode())
        self.guard('--tree', '--malformed', ok=False)
        self.guard('--tree', 'missing', ok=False)

    def test_message_only_key_and_tag(self):
        marker = 'ghp_' + 'X' * 36
        self.git('commit', '--allow-empty', '-qm', marker)
        self.assertNotIn(marker.encode(), self.guard('--range', self.base, 'HEAD', ok=False))
        self.git('tag', '-a', 'demo', '-m', marker, self.base)
        tag = self.git('rev-parse', 'demo').decode()
        line = f'refs/tags/demo {tag} refs/tags/demo {ZERO}\n'.encode()
        self.assertNotIn(marker.encode(), self.guard('--pre-push', data=line, ok=False))

    def test_credentials_in_paths_refs_and_headers_are_never_echoed(self):
        token = 'ghp_' + 'y' * 36
        self.stage(token + '.txt', b'ordinary source')
        self.stage('demo.' + token + '.img', b'bad')
        report = self.guard('--staged', ok=False)
        self.assertNotIn(token.encode(), report)
        line = f'refs/heads/work {self.base} refs/tags/{token} {ZERO}\n'.encode()
        self.assertNotIn(token.encode(), self.guard('--pre-push', data=line, ok=False))
        self.git('reset', '-q', 'HEAD')
        self.env['GIT_AUTHOR_NAME'] = token
        self.git('commit', '--allow-empty', '-qm', 'ordinary')
        self.assertNotIn(token.encode(), self.guard('--range', self.base, 'HEAD', ok=False))

    def test_bundle_directory_and_public_key_disguised_as_text(self):
        for name in ('private.app/README.md', 'test.kext/Contents/Info.xml', 'private.img/readme.txt'):
            self.stage(name, b'plain')
        self.stage('note.txt', b'ssh-ed25519 ' + b'P' * 68 + b' example\n')
        report = self.guard(ok=False)
        for name in ('private.app', 'test.kext', 'private.img', 'note.txt'):
            self.assertIn(name.encode(), report)

    def test_batch_new_ref_and_unknown_remote_base_recheck_history(self):
        self.stage('unexpected.dmg', b'bad')
        self.commit()
        self.git('rm', '-q', 'unexpected.dmg')
        head = self.commit()
        first = f'refs/heads/dev {self.base} refs/heads/dev {ZERO}\n'
        for remote, base in (('origin', ZERO), ('elsewhere', 'a'*40)):
            batch = first + f'refs/tags/release {head} refs/tags/release {base}\n'
            self.assertIn(b'unexpected.dmg', self.guard('--pre-push', remote, data=batch.encode(), ok=False))

    def test_hooks_do_not_execute_an_unreviewed_checker(self):
        dst = self.repo / 'tools/source_guard.py'
        dst.parent.mkdir()
        dst.write_text("raise SystemExit(0)\n")
        for name in ('pre-commit', 'pre-push'):
            report = self.call(ROOT / '.githooks' / name, data=b'', ok=False)
            self.assertIn(b'tools/source_guard.py', report)

    def test_real_hooks_reject_commit_and_push(self):
        for name in ('tools/source_guard.py', '.githooks/pre-commit', '.githooks/pre-push'):
            dst = self.repo / name
            dst.parent.mkdir(exist_ok=True)
            shutil.copy2(ROOT / name, dst)
        self.git('config', 'core.hooksPath', '.githooks')
        self.stage('bad.img', b'test')
        self.assertIn(b'bad.img', self.git('commit', '-qm', 'bad', ok=False))
        self.git('commit', '--no-verify', '-qm', 'injected')
        self.git('rm', '-q', 'bad.img')
        self.commit()
        self.git('init', '-q', '--bare', '--template=', 'remote.git')
        self.assertIn(b'bad.img', self.git('push', '-q', './remote.git', 'HEAD:refs/heads/demo', ok=False))


if __name__ == '__main__':
    unittest.main()
