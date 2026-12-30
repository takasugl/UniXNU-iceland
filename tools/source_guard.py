#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Source-only gate. Run from the repository root with Git 2.36+ and Python 3.9+.

Read raw Git objects without checkout, clean/smudge filters or textconv. Never
print file contents, messages, remote names, URLs or Git error output.
"""
import argparse
import json
import os
from pathlib import PurePosixPath
import re
import subprocess
import sys
import unicodedata

MAX_BYTES = 1 << 20
# Existing upstream evidence and the reviewed U-Boot environment. No wildcard
# exceptions: changing the bytes, path or file mode requires a new review.
BASELINE = {
    (b'evidence/full-6subsys-v15-boot.log', b'100644', b'1f59a799f0121852aa0edb503f7509e362047305'),
    (b'scripts/installer/uboot/loader.env', b'100644', b'a8045fceb1bc0c361d49dc4d58c7c89331cfc689'),
}
SOURCE = set("""
    .c .cc .cpp .cxx .h .hh .hpp .hxx .m .mm .swift .s .asm .rs .go .py .sh .bash .zsh
    .command .pl .rb .lua .js .ts .css .html .java .kt .metal .glsl .md .rst .txt
    .json .toml .xml .plist .yaml .yml .ini .conf .cfg .config .mk .cmake .dts .dtsi .asl
    .def .in .inc .ld .lds .patch .diff .sha256 .license .lock
""".split())
NAMES = set("""
    .gitignore .gitattributes .gitkeep .editorconfig .clang-format .clang-tidy
    license copying authors readme notice makefile kconfig kbuild series init
    dockerfile pre-commit pre-push
""".split())
PRIVATE_DIRS = set("""
    .git .ssh .gnupg .aws .env .venv .cache __pycache__ node_modules
    build builds dist out output outputs artifacts release releases cache
    ipsw firmware blobs binaries dumps backups backup secrets logs evidence
""".split())
BANNED_PARTS = set("""
    bin blob binary img raw iso esp dbr kc kext macho adt trustcache gpuaddon ipsw aea
    dmg sparse sparsebundle sparseimage disk mbn dtb dtbo im4p img4 shsh shsh2 zip tar
    tgz xz zst gz bz2 lz4 7z rar cpio deb rpm pkg app bundle dylib so a o ko efi
    apk jar class exe dll pdb dmp dump core bak backup log trace panic crash ips
    sysdiagnose mobileconfig mobileprovision key pem p8 p12 pfx der cer crt pub kdbx
    keychain keychain-db env netrc credentials secrets authorized_keys id_ed25519 id_rsa
""".split())
PEM = re.compile(rb'-----BEGIN (?:[A-Z0-9]+ )*(?:PRIVATE KEY|PUBLIC KEY|CERTIFICATE)-----')
TOKEN = re.compile(
    rb'(?:gh[pousr]_[0-9a-zA-Z]{30,}|github_pat_[0-9A-Za-z_]{30,}|(?:AKIA|ASIA)[0-9A-Z]{16}'
    rb'|xox[baprs]-[0-9a-zA-Z-]{12,}|sk-(?:proj-)?[0-9A-Za-z_-]{32,}'
    rb'|(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)[ \t]+[a-zA-Z0-9+/]{32,}'
    rb'|https?://[^/\s:@]+:[^/\s@]+@)'
)
ASSIGN = re.compile(
    rb'''(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|aws_secret_access_key|password|passwd|psk)'''
    rb'''["']?\s*[:=]\s*["']?[a-zA-Z0-9+_./!@#$%^&*=-]{12,}(?=["'\s,}]|$)'''
)
ENCODED = re.compile(
    rb'[a-zA-Z0-9+/]{128,}|data:[^\s,]{0,100};base64,[a-zA-Z0-9+/]{24,}'
    rb'|(?:\\x[0-9a-fA-F]{2}){64,}'
    rb'|(?:0[xX][0-9a-fA-F]{2}[,\s]+){96,}'
    rb'|(?:\b[0-9]{1,3},\s*){128,}'
)
WRAPPED = re.compile(rb'''(?m)(?:^[ \t"']*[a-zA-Z0-9+/]{32,}={0,2}["', \t]*\r?\n){3,}''')
DEVICE = re.compile(rb'(?m)^(?:\[\s*[0-9]+\.[0-9]{3,}\]\s+|panic\(cpu [0-9]+ caller |BOOTLOADER LOG:)')
ENV = dict(os.environ, GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1',
           GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0')


def file_rule(path):
    try:
        name = unicodedata.normalize('NFKC', path.decode('utf-8')).casefold()
    except UnicodeDecodeError:
        return '路径不是 UTF-8'
    if any(not c.isprintable() for c in name) or '\\' in name or any(
            part in ('', '.', '..') or part.endswith((' ', '.')) for part in name.split('/')):
        return '不安全的路径'
    item = PurePosixPath(name)
    if (PRIVATE_DIRS.intersection(item.parts[:-1])
            or any(BANNED_PARTS.intersection(part.split('.')[1:]) for part in item.parts[:-1])):
        return '产物、固件或私有资料目录'
    stem, *extensions = item.name.split('.')
    if (BANNED_PARTS.intersection(extensions) or stem in {'credentials', 'secrets', 'authorized_keys'}
            or stem.startswith(('kernelcache', 'id_ecdsa', 'id_rsa', 'id_ed25519'))):
        return '镜像、二进制、日志、备份或凭据'
    if item.suffix not in SOURCE and item.name not in NAMES and not item.name.endswith('_defconfig'):
        return '未列入源码或文档清单的类型'
    return None


def content_rule(data):
    if data is None:
        return '超过 1 MiB 的对象'
    try:
        data.decode('utf-8')
    except UnicodeDecodeError:
        return '非 UTF-8 二进制内容'
    if re.search(rb'[\x00-\x08\x0b\x0e-\x1f\x7f]', data):
        return '含二进制控制字符'
    if re.search(rb'(?m)^version https?://(?:git-lfs.github.com/spec/|git-media.io/v/)', data):
        return 'Git LFS 指针'
    if re.search(rb'(?m)^(?:GIT binary patch|Binary files .* differ)\r?$', data):
        return '二进制补丁'
    # A source file may compare an isolated PEM delimiter as a literal.
    if any(m.start() == 0 or data[m.start()-1:m.start()] in b' \n\t'
           or re.match(rb'(?:[\n\r]|\\n[0-9a-zA-Z])', data[m.end():m.end()+3]) for m in PEM.finditer(data)):
        return '密钥或证书内容'
    if TOKEN.search(data) or ASSIGN.search(data):
        return '疑似访问凭据'
    if DEVICE.search(data):
        return '疑似设备日志'
    if ENCODED.search(data) or WRAPPED.search(data + b'\n'):
        return '疑似编码载荷或嵌入二进制'
    return None


class Invalid(Exception):
    pass


def git(*args, optional=False):
    p = subprocess.run(['git', *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, env=ENV)
    if p.returncode:
        if optional:
            return None
        raise Invalid()
    return p.stdout


def oid(value):
    if not re.fullmatch(rb'(?:[0-9a-f]{40}|[0-9a-f]{64})', value):
        raise Invalid()
    return value


def resolve(ref, *, optional=False):
    result = git('rev-parse', '--verify', '--end-of-options', ref + '^{object}', optional=optional)
    return oid(result.strip()) if result else None


class Guard:
    def __init__(self, reader):
        self.reader = reader
        self.issues = set()
        self.paths = set()
        self.blobs = {}
        self.trees = set()

    def read(self, obj, kind):
        # Inspect the header before requesting contents, even for huge blobs.
        def query(command):
            self.reader.stdin.write(command + b' ' + oid(obj) + b'\n')
            self.reader.stdin.flush()
            actual, type_, size = self.reader.stdout.readline().split()
            if actual != obj or type_ != kind or not size.isdigit():
                raise Invalid()
            return int(size)
        size = query(b'info')
        if size > MAX_BYTES:
            return None
        if query(b'contents') != size:
            raise Invalid()
        data = self.reader.stdout.read(size)
        if len(data) != size or self.reader.stdout.read(1) != b'\n':
            raise Invalid()
        return data

    def entries(self, listing, *, index=False):
        for entry in listing.split(b'\0'):
            if not entry:
                continue
            meta, path = entry.split(b'\t', 1)
            if TOKEN.search(path) or ASSIGN.search(path):
                self.issues.add((b'<path>', '路径疑似包含访问凭据'))
                continue
            if index:
                mode, obj, stage = meta.split()
                if stage != b'0':
                    self.issues.add((path, '索引存在未解决的冲突'))
                    continue
            else:
                mode, _, obj = meta.split()
            key = path, mode, oid(obj)
            if key in self.paths or key in BASELINE:
                continue
            self.paths.add(key)
            problem = file_rule(path)
            if mode not in (b'100644', b'100755'):
                problem = '不允许符号链接、子模块或特殊文件'
            if not problem:
                if obj not in self.blobs:
                    self.blobs[obj] = content_rule(self.read(obj, b'blob'))
                problem = self.blobs[obj]
            if problem:
                self.issues.add((path, problem))

    def tree(self, tree):
        if tree not in self.trees:
            self.entries(git('ls-tree', '-r', '-z', '--full-tree', oid(tree)))
            self.trees.add(tree)

    def message(self, obj, kind):
        data = self.read(obj, kind)
        if data is None:
            raise Invalid()
        headers, sep, message = data.partition(b'\n\n')
        if not sep:
            raise Invalid()
        if TOKEN.search(headers) or ASSIGN.search(headers):
            self.issues.add((b'<metadata>', '提交或标签元数据疑似包含访问凭据'))
        reason = content_rule(message)
        if reason:
            self.issues.add((b'<message>', reason))
        return headers.split(b'\n', 1)[0]

    def commit(self, obj):
        while git('cat-file', '-t', obj).strip() == b'tag':
            line = self.message(obj, b'tag')
            if not line.startswith(b'object '):
                raise Invalid()
            obj = oid(line[7:])
        if git('cat-file', '-t', obj).strip() != b'commit':
            raise Invalid()
        return obj

    def history(self, base, head, *, unknown_base=False):
        if git('rev-parse', '--is-shallow-repository').strip() != b'false':
            raise Invalid()
        end = self.commit(resolve(head))
        args = [end]
        if base not in ('0' * 40, '0' * 64):
            start = resolve(base, optional=unknown_base)
            if start:
                args += ['--not', self.commit(start)]
        # Every reachable new commit, including side branches and deleted files.
        commits = git('rev-list', *args).splitlines()
        for item in commits or [end]:
            line = self.message(oid(item), b'commit')
            if not line.startswith(b'tree '):
                raise Invalid()
            self.tree(oid(line[5:]))

    def push(self, lines):
        for line in lines:
            _, head, remote_ref, base = line.split()
            if not remote_ref.startswith(b'refs/') or len(oid(head)) != len(oid(base)):
                raise Invalid()
            if head.strip(b'0'):
                if TOKEN.search(remote_ref) or ASSIGN.search(remote_ref):
                    self.issues.add((b'<ref>', '推送目标名疑似包含访问凭据'))
                self.history(base.decode(), head.decode(), unknown_base=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--staged', action='store_true')
    group.add_argument('--tree', metavar='REF')
    group.add_argument('--range', nargs=2, metavar=('BASE', 'HEAD'))
    group.add_argument('--pre-push', nargs='?', const='', metavar='REMOTE')
    args = parser.parse_args()
    try:
        with subprocess.Popen(['git', 'cat-file', '--batch-command'], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV) as reader:
            guard = Guard(reader)
            if args.tree is not None:
                guard.tree(resolve(args.tree + '^{tree}'))
            elif args.range:
                guard.history(*args.range)
            elif args.pre_push is not None:
                guard.push(sys.stdin.buffer)
            else:
                guard.entries(git('ls-files', '--stage', '--full-name', '-z', '--', ':/'), index=True)
        if reader.returncode:
            raise Invalid()
    except (Invalid, OSError, ValueError, IndexError):
        print('Git — 无法完整核实对象或历史，请检查引用、仓库完整性及 Git 版本', file=sys.stderr)
        return 2
    for path, reason in sorted(guard.issues):
        safe = json.dumps(path.decode('utf-8', errors='replace'), ensure_ascii=False)
        print(f'{safe} — {reason}', file=sys.stderr)
    return int(bool(guard.issues))


if __name__ == '__main__':
    raise SystemExit(main())
