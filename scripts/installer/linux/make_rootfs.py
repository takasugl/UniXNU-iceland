#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build a local OPD2513 ARM64 rootfs from explicit module, firmware and public-key paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess as sp
import sys
import tempfile
from urllib.parse import unquote

if __package__:
    from . import start
else:
    import start

HERE = Path(__file__).resolve().parent
MULTIARCH = 'aarch64-linux-gnu'
FONT = 'usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc'
LZFSE_LOCK = ('ad985854d35f0383ce1b2a627c0fdc95d1d646409acfbabc98bcdf8beb605355'
              '  liblzfse1_1.0-1_arm64.deb')
MODULES = ('rfkill', 'qcom-rng', 'qcom_stats', 'pwrseq-qcom-wcn', 'pci-pwrctrl-pwrseq',
           'qrtr', 'mhi', 'qrtr-mhi', 'cfg80211', 'mac80211', 'ath12k', 'ath12k_wifi7',
           'hid-generic', 'usbhid', 'exfat', 'qrtr-smd', 'qcom_pd_mapper', 'qcom_glink_smem', 'qcom_common',
           'qcom_sysmon', 'qcom_q6v5', 'qcom_pil_info', 'qcom_q6v5_pas', 'qcom_battmgr')
TOUCH = ('spi-geni-qcom', 'nt36536_ts')
INSTALL_MODULES = ('iceland_fresh', 'iceland_stock_gpt', 'iceland_firstboot', 'iceland_clean',
                   'iceland_media', 'iceland_origin', 'iceland_transaction', 'iceland_install_ui',
                   'iceland_online', 'iceland_apple', 'iceland_account', 'iceland_local', 'iceland_adt',
                   'iceland_link', 'iceland_rebuild', 'iceland_components', 'iceland_esp')
# These are independent device probes, so ath12k's ELF dependencies do not
# pull them in. In particular the WLAN firmware uses QRTR over MHI, not SMD.
WLAN_ALIASES = {
    'pwrseq_qcom_wcn': 'of:N*T*Cqcom,wcn7860-pmu',
    'pci_pwrctrl_pwrseq': 'of:N*T*Cpci17cb,110e',
    'ath12k_wifi7': 'pci:v000017CBd0000110Esv*sd*bc*sc*i*',
    'qrtr_mhi': 'mhi:IPCR',
}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, **kwargs):
    return sp.run(args, check=True, stdout=sys.stderr, **kwargs)


def install(src, dest, mode=0o644):
    dest.parent.mkdir(parents=True, exist_ok=True)
    check(not dest.is_symlink(), f'overlapping destination: {dest}')
    shutil.copyfile(src, dest)
    dest.chmod(mode)


def locked_packages(dest, debs, *, online=False, download=True):
    debs.mkdir(parents=True, exist_ok=True)
    packages = []
    need = []
    rows = (HERE / 'ubuntu-noble.sha256').read_text().splitlines()
    if online:
        rows.append(LZFSE_LOCK)
    for row in rows:
        digest, filename = row.split()
        package = debs / filename
        if not package.is_file():
            name, version, _ = unquote(filename).split('_')
            need.append(f'{name}={version}')
        packages.append((package, digest))
    if need:
        check(download, 'missing cached Ubuntu packages: ' + ', '.join(need))
        run('apt-get', '-o', 'Acquire::Retries=2', 'download', *need, cwd=debs)
    for package, digest in packages:
        check(not package.is_symlink() and hashlib.sha256(package.read_bytes()).hexdigest() == digest,
              f'unexpected Ubuntu package: {package}')
    for package, _ in packages:
        run('dpkg-deb', '-x', package, dest)


def first_runtime(root):
    for name in ('usr/sbin/mke2fs', 'usr/sbin/e2fsck', 'usr/bin/unshare'):
        install('/' + name, root / name, 0o755)
    for name in ('etc/mke2fs.conf', 'usr/share/doc/e2fsprogs/copyright', 'usr/share/doc/util-linux/copyright'):
        install('/' + name, root / name)


def online_runtime(root, args, pkgs):
    # Only the first-use operator root needs these. Do not copy arbitrary
    # repositories, a site-packages tree or local configuration.
    helper = args.reference / 'tools/apple_aea.py'
    check(not helper.is_symlink() and hashlib.sha256(helper.read_bytes()).hexdigest() ==
          'b3ea90c9c121002271b3b4eb1cccb1f66e63304293286ca90ed4638e10fdb7b5',
          'expected the v0.16.0 archive helper')
    install(helper, root / 'opt/iceland/apple_aea.py')
    for tool in ('mkapfs', 'apfsck'):
        src = args.apfs_tools / tool
        check(not src.is_symlink() and b'INTERP' not in sp.check_output(['readelf', '-l', src]),
              'use static APFS tools')
        install(src, root / 'opt/iceland/bin' / tool, 0o755)
    module = args.apfs_tools / 'apfs.ko'
    for field, expected in [('vermagic', args.kernel_release), ('name', 'apfs'), ('version', '03187127')]:
        check(not module.is_symlink() and sp.check_output(['modinfo', '-F', field, module],
              text=True).split()[0] == expected, 'incompatible APFS module')
    check(not sp.check_output(['modinfo', '-F', 'depends', module]).strip(),
          'APFS module has unresolved dependencies, build the dependencies into the kernel')
    # hardware() creates lib/modules. Stage the module afterwards.
    install(pkgs / 'usr/lib' / MULTIARCH / 'liblzfse.so.1.0', root / 'lib/liblzfse.so.1')
    legacy = 'usr/lib/' + MULTIARCH + '/ossl-modules/legacy.so'
    install('/' + legacy, root / legacy)
    site = Path('usr/lib/python3/dist-packages')
    shutil.copytree('/' + str(site / 'cryptography'), root / site / 'cryptography',
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'tests'))
    backend, = (Path('/') / site).glob('_cffi_backend.cpython-312-*.so')
    install(backend, root / site / backend.name)
    for package in ('python3-cffi-backend', 'python3-cryptography'):
        doc = 'usr/share/doc/' + package + '/copyright'
        install('/' + doc, root / doc)
    install('/usr/share/common-licenses/GPL-2', root / 'usr/share/doc/apple_aea/GPL-2')


def userspace(root, pkgs, args):
    release = args.kernel_release
    # Never copy a complete machine root, boot ramdisk, host trust store, network config or /etc.
    for d in ('dev', 'proc', 'sys', 'run', 'tmp', 'root', 'etc', 'bin', 'sbin', 'usr/sbin', 'usr/bin',
              'usr/lib/ssl', 'lib', 'rescue', 'opt/iceland', 'var', 'etc/udhcpc', 'usr/share/udhcpc'):
        (root / d).mkdir(exist_ok=True, parents=True)
    (root / 'root').chmod(0o700)
    (root / 'tmp').chmod(0o1777)
    (root / 'var/run').symlink_to('../run')
    install('/usr/bin/busybox', root / 'bin/busybox', 0o755)
    applets = ('ash awk base64 basename blockdev cat chmod chown cp cut date dd dirname dmesg echo env '
               'false find findfs grep head hostname ifconfig insmod ls lsmod mkdir mktemp mount mv poweroff '
               'printf readlink reboot rm route sed sh sha256sum sleep sort stat stty sync sysctl test timeout '
               'touch tr true udhcpc umount uname usleep wc [').split()
    check(set(applets) <= set(sp.check_output(['busybox', '--list'], text=True).split()), 'missing applet')
    for cmd in applets:
        (root / 'bin' / cmd).symlink_to('busybox')
    for name in ('reboot', 'poweroff', 'udhcpc', 'blockdev'):
        (root / 'sbin' / name).symlink_to('../bin/busybox')
    for name in ('usr/bin/python3.12', 'usr/bin/openssl', 'usr/sbin/ip', 'usr/sbin/blkid'):
        install('/' + name, root / name, 0o755)
    (root / 'sbin/blkid').symlink_to('../usr/sbin/blkid')
    (root / 'usr/bin/python3').symlink_to('python3.12')
    for name in ('iw', 'wpa_supplicant', 'wpa_cli', 'wpa_passphrase'):
        src = next((pkgs / f'usr/{d}/{name}' for d in ('bin', 'sbin') if (pkgs / f'usr/{d}/{name}').is_file()))
        install(src, root / src.relative_to(pkgs), 0o755)
    shutil.copytree('/usr/lib/python3.12', root / 'usr/lib/python3.12', symlinks=True,
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'config-3.12-*', 'sitecustomize.py',
                                                  'test', 'tests'))
    pil = 'usr/lib/python3/dist-packages/PIL'
    shutil.copytree(pkgs / pil, root / pil, ignore=shutil.ignore_patterns('__pycache__'))
    install(pkgs / FONT, root / FONT)
    if args.first_install:
        first_runtime(root)
    if args.apfs_tools:
        online_runtime(root, args, pkgs)
    # ldd is used only with Ubuntu runtime binaries and pinned Ubuntu packages.
    env = dict(os.environ, LD_LIBRARY_PATH=str(pkgs / 'usr/lib' / MULTIARCH), LANG='C')
    elf = list((root / 'usr').rglob('*.so')) + [p for d in ('usr/bin', 'usr/sbin')
                                                for p in (root / d).iterdir() if not p.is_symlink()]
    linked = sp.check_output(['ldd', *sorted(elf)], env=env, text=True)
    check('not found' not in linked, 'missing .so: ' + str([s for s in linked.splitlines() if 'not found' in s]))
    for lib in sorted(set(re.findall(r'^\s+(?:\S+ => )?(/\S+) \(0x', linked, re.M))):
        dest = root / 'lib' / Path(lib).name
        install(lib, dest, 0o755 if 'ld-linux' in lib else 0o644)
    for name in ('libnss_dns.so.2', 'libnss_files.so.2'):
        install(Path('/usr/lib') / MULTIARCH / name, root / 'lib' / name)
    # Noto and the application dependencies retain their package copyright notices.
    for doc in sorted((pkgs / 'usr/share/doc').glob('*/copyright')):
        install(doc, root / doc.relative_to(pkgs))
    for name in ('busybox-static', 'python3.12', 'openssl', 'iproute2', 'ca-certificates'):
        doc = f'usr/share/doc/{name}/copyright'
        install('/' + doc, root / doc)
    install('/usr/share/zoneinfo/Asia/Shanghai', root / 'etc/localtime')
    ca = root / 'etc/ssl/certs/ca-certificates.crt'
    ca.parent.mkdir(parents=True)
    # Exclude localhost and any enterprise/custom roots. Respect disabled Mozilla CAs.
    sources = sorted(line for line in Path('/etc/ca-certificates.conf').read_text().splitlines()
                     if re.fullmatch(r'mozilla/[A-Za-z0-9._+-]+\.crt', line))
    check(len(sources) > 80, 'too few enabled Mozilla root certificates')
    ca.write_bytes(b''.join((Path('/usr/share/ca-certificates') / name).read_bytes().rstrip() + b'\n' for name in sources))
    (root / 'usr/lib/ssl/cert.pem').symlink_to('../../../etc/ssl/certs/ca-certificates.crt')
    (root / 'etc/nsswitch.conf').write_text('hosts: files dns\n')
    (root / 'etc/hosts').write_text('127.0.0.1 localhost\n::1 localhost\n')
    (root / 'etc/resolv.conf').write_text('')
    (root / 'etc/passwd').write_text('root:!:0:0:root:/root:/bin/false\n')
    (root / 'etc/group').write_text('root:x:0:\n')
    init = root / 'rescue/mainline-init'
    init.write_text((HERE / 'init').read_text().replace('@KERNEL_RELEASE@', release))
    init.chmod(0o755)
    (root / 'init').symlink_to('rescue/mainline-init')
    install(HERE / 'dhcp.py', root / 'etc/udhcpc/default.script', 0o755)
    (root / 'usr/share/udhcpc/default.script').symlink_to('../../../etc/udhcpc/default.script')


def hardware(root, args):
    modules = args.modules
    tables = [line.split(':')[0] for line in (modules / 'modules.dep').read_text().splitlines()]
    loaded = set()
    (root / 'lib/modules').mkdir()
    for name in TOUCH + MODULES:
        target = root / 'lib/modules' / (name.replace('-', '_') + '.ko')
        if name in TOUCH:
            install(args.touch_modules / (name + '.ko'), target)
        else:
            source, = [modules / item for item in tables if item.endswith('/' + name + '.ko.zst')]
            check(source.resolve().is_relative_to(modules.resolve()), 'module outside expected directory')
            run('zstd', '-qd', source, '-o', target)
            if not sp.check_output(['modinfo', '-F', 'signer', target]).strip():
                run('strip', '--strip-debug', target)
        def modinfo(field):
            return sp.check_output(['modinfo', '-F', field, target], text=True).strip()
        check(modinfo('vermagic').startswith(args.kernel_release + ' '), f'wrong module version: {name}')
        check(modinfo('name') == target.stem, f'module name mismatch: {name}')
        alias = WLAN_ALIASES.get(target.stem)
        if alias:
            check(alias in modinfo('alias').splitlines(), f'{name} lacks required device alias {alias}')
        deps = set(filter(None, modinfo('depends').split(',')))
        check(deps <= loaded, f'module dependencies not met: {deps - loaded}')
        loaded.add(modinfo('name'))
        target.chmod(0o644)
    check(WLAN_ALIASES.keys() <= loaded, 'missing WCN7860 device driver')
    for name in ('regulatory.db', 'regulatory.db.p7s'):
        install(args.regulatory / name, root / 'lib/firmware' / name)
    for name in ('amss.bin', 'aux_ucode.bin', 'board.bin', 'm3.bin', 'qdss.cfg', 'regdb.bin'):
        fw = f'ath12k/WCN7860/hw2.0/{name}'
        install(args.wifi_firmware / fw, root / 'lib/firmware' / fw)
    install(args.touch_firmware, root / 'lib/firmware/novatek/novatek_nt36536_fw.bin')
    for name in ('adsp.mbn', 'adsp_dtb.mbn', 'cdsp.mbn', 'cdsp_dtb.mbn'):
        install(args.dsp_firmware / name, root / 'lib/firmware/qcom/kaanapali/iceland' / name)


def verify(root):
    # Exercise ARM64 libraries in the exact staged filesystem, unprivileged with no device nodes.
    cmd = ['sudo', '-n', 'chroot', '--userspec=65534:65534', root, '/bin/env', '-i',
           'PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'PYTHONDONTWRITEBYTECODE=1', 'PYTHONUTF8=1',
           'UNIXNU_ROOT=/opt/UniXNU', 'PYTHONPATH=/opt/iceland:/opt/UniXNU/scripts:/opt/UniXNU/drivers/DarwinBoot/Test']
    run(*cmd, '/bin/sh', '-n', '/rescue/mainline-init')
    # DEVNULL works in the minimal chroot without creating or binding real device nodes.
    (root / 'dev/null').touch()
    (root / 'dev/null').chmod(0o666)
    run(*cmd, '/usr/bin/python3', '-B', '-', input=(HERE / 'smoke.py').read_bytes())
    (root / 'dev/null').unlink()
    # Version checks do not require a random device. On the tablet devtmpfs supplies it.
    for program in ('wpa_supplicant', 'wpa_cli'):
        out = sp.run([*cmd, program, '-v'], capture_output=True, check=True)
        check(b'v2.10' in out.stdout, f'unexpected version: {program}')
        print(next(line for line in out.stdout.decode().splitlines() if 'v2.10' in line), file=sys.stderr)
    run(*cmd, 'iw', '--version')
    check(b'iproute2' in sp.run([*cmd, 'ip', '-V'], capture_output=True, check=True).stdout, 'ip tool')
    run(*cmd, 'openssl', 'pkey', '-pubin', '-in', '/etc/iceland/update.pub', '-noout')
    run(*cmd, 'openssl', 'version')


def check_mode(args):
    if getattr(args, 'volume_tools', False):
        check(args.first_install and args.operator and args.apfs_tools and
              not any(getattr(args, k, None) for k in ('local_parts', 'offline', 'provision')),
              'offline volume rehearsal requires APFS tools and no deployment inputs')
    check(not getattr(args, 'local_parts', None) or (args.operator and
          (args.resident or (args.first_install and args.apfs_tools))),
          'private parts are only for a local online installer or resident operator')
    check(bool(getattr(args, 'reference', None)) == bool(getattr(args, 'apfs_tools', None))
          and (not getattr(args, 'reference', None) or args.first_install),
          'supply --reference and --apfs-tools together for first install only')
    check(not args.first_install or (args.operator and not args.resident and not args.usb_host_public),
          'first install requires a non-resident operator image with USB diagnostics disabled')


def mode_markers(args):
    # FIRST selects the loader ABI. Only a stock profile may arm the installer.
    if getattr(args, 'volume_tools', False):
        return {start.FIRST: start.VOLUME_MODE, start.VOLUME: start.VOLUME_MODE,
                start.ONLINE: b'OPD2513-online-v1'}
    flags = {start.OPERATOR: b'v0.2'} if args.operator else {}
    if args.first_install:
        flags[start.FIRST] = b'OPD2513-stock-v1'
        if args.apfs_tools:
            flags[start.ONLINE] = b'OPD2513-online-v1'
    return flags


def volume_sources(root, reference):
    """Stage only the five pinned reference modules, their notices and local tooling."""
    import iceland_volume as volume
    files = volume.sources(reference)
    for name, digest in start.VOLUME_NOTICES.items():
        files[name] = volume._checked(reference / name, digest, 65536)
    for name, data in files.items():
        target = root / 'opt/iceland' / name
        check(start.VOLUME_PINS['opt/iceland/' + name] == start.sha(data), 'volume source pin mismatch')
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(data)
    for module in start.VOLUME_MODULES:
        script = HERE.parent / ('iceland_' + module + '.py')
        check(not script.is_symlink() and script.is_file(), 'missing volume module')
        install(script, root / 'opt/iceland' / script.name)


def scripts(root, args):
    check_mode(args)
    key = args.public_key
    check(key.is_file() and not key.is_symlink() and key.stat().st_size < 4096, 'expected a public key file')
    encoded = key.read_bytes()
    check(re.fullmatch(rb'-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n?', encoded),
          'only a PEM public key may be supplied')
    der = sp.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=encoded)
    check(len(der) == 44 and der.startswith(bytes.fromhex('302a300506032b6570032100')),
          'expected an Ed25519 update key')
    (root / 'etc/iceland').mkdir()
    (root / 'etc/iceland/update.pub').write_bytes(encoded)
    for name, data in mode_markers(args).items():
        (root / name).write_bytes(data)
    if args.first_install and args.apfs_tools:
        install(args.apfs_tools / 'apfs.ko', root / 'lib/modules/apfs.ko')
    if args.usb_host_public:
        host = args.usb_host_public
        check(not args.operator and args.provision and args.offline,
              'USB diagnostics require the read-only first-use kit')
        check(host.is_file() and not host.is_symlink() and host.stat().st_size < 4096, 'expected USB public key')
        raw = host.read_bytes()
        check(re.fullmatch(rb'-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+-----END PUBLIC KEY-----\n?', raw),
              'USB host key must be a public PEM')
        host_der = sp.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=raw)
        check(len(host_der) == 44 and host_der[:12] == der[:12] and host_der != der,
              'use a separate Ed25519 diagnostic host key')
        (root / 'etc/iceland/usb-host.pub').write_bytes(raw)
    for name in ('scripts/dual_sys/gpt.py', 'drivers/DarwinBoot/Test/packed_ramdisk.py'):
        install(args.unixnu / name, root / 'opt/UniXNU' / name)
    if args.operator and (args.resident or args.apfs_tools):
        os.environ['UNIXNU_ROOT'] = str(args.unixnu.resolve())
        sys.path.insert(0, str(HERE.parent))
        import iceland_link as link
        import iceland_rebuild as rb
        files, profile = link.sources(args.unixnu)
        for name, data in files.items():
            target = root / 'opt/UniXNU' / link.TOOLS / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        config = root / 'opt/UniXNU' / link.PROFILE
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_bytes(profile)
        install(args.unixnu / link.TOOLS / 'LICENSE', root / 'usr/share/doc/XnuPrelink/LICENSE')
        if getattr(args, 'volume_tools', False):
            volume_sources(root, args.reference)
            for name in ('scripts/unixnu/udif.py', 'scripts/unixnu/util.py'):
                install(args.unixnu / name, root / 'opt/UniXNU' / name)
            install(args.unixnu / 'LICENSE', root / 'usr/share/doc/UniXNU/LICENSE')
            for name, digest in start.VOLUME_PINS.items():
                target = root / name
                check(not target.is_symlink() and target.is_file() and start.sha(target.read_bytes()) == digest,
                      f'missing or changed volume dependency: {name}')
        if args.local_parts:
            kind = 'first' if args.first_install else 'boot'
            keys = {p.name for p in args.local_parts.iterdir()}
            check(bool(rb.names(kind) - keys) and rb.names(kind) - keys <= rb.PUBLIC,
                  'invalid local component selection')
            dest = root / 'opt/iceland-private' / kind
            dest.mkdir(mode=0o700, parents=True)
            for name, data in rb.read_parts(args.local_parts, kind, subset=keys).items():
                (dest / name).write_bytes(data)
                (dest / name).chmod(0o600)
    for name in ('tablet', 'iceland_layout', 'iceland_probe', 'iceland_backup', 'iceland_center',
                 'iceland_screen', 'iceland_update', 'iceland_usb', 'iceland_wifi', 'iceland_clock',
                 'iceland_diag', 'iceland_health', 'iceland_ncm', *INSTALL_MODULES):
        script = HERE.parent / (name + '.py')
        install(script, root / 'opt/iceland' / script.name)
    for name, directory, files in (
            ('provision', args.provision, {'manifest.json', 'manifest.sig', 'loader.bin', 'linux-efi-kit.img'}),
            ('offline', args.offline, {'manifest.json', 'manifest.sig', 'boot.img'})):
        if not directory:
            continue
        check(directory.is_dir() and not directory.is_symlink() and
              {p.name for p in directory.iterdir()} == files, f'unexpected files in {name}')
        for item in sorted(files):
            src = directory / item
            check(not src.is_symlink() and src.is_file() and 0 < src.stat().st_size <= 192 << 20,
                  f'bad signed input: {item}')
            install(src, root / 'opt' / name / item)
        # The exact staged files are authenticated in the unprivileged chroot by smoke.py.


def pack(root, output):
    # No host timestamps, local ownership, hard links or special files.
    src = []
    for path in sorted(root.rglob('*')):
        check(path.is_symlink() or path.is_file() or path.is_dir(), f'special file: {path}')
        os.utime(path, (0, 0), follow_symlinks=False)
        src.append(os.fsencode(path.relative_to(root)))
    archive = sp.check_output(['cpio', '--quiet', '--create', '--format=newc', '--owner=0:0',
                               '--reproducible', '--null'], cwd=root, input=b'\0'.join(src) + b'\0')
    compressed = sp.check_output(['lz4', '-q', '-l', '-9', '-c'], input=archive)
    check(sp.check_output(['lz4', '-q', '-d', '-c'], input=compressed) == archive, 'initramfs round trip')
    output.parent.mkdir(exist_ok=True, parents=True)
    with output.open('xb') as f:
        f.write(compressed)
    print(json.dumps(dict(bytes=len(compressed), entries=len(src), sha256=hashlib.sha256(compressed).hexdigest())))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-release', required=True, help='exact uname -r of the target kernel')
    parser.add_argument('--modules', required=True, type=Path, help='directory with modules.dep and kernel/')
    parser.add_argument('--touch-modules', required=True, type=Path, help='directory with both touch .ko files')
    parser.add_argument('--touch-firmware', required=True, type=Path, help='NT36536 firmware file')
    parser.add_argument('--wifi-firmware', required=True, type=Path, help='firmware root with ath12k/')
    parser.add_argument('--dsp-firmware', required=True, type=Path, help='directory with four DSP .mbn images')
    parser.add_argument('--regulatory', required=True, type=Path, help='directory with both regulatory.db files')
    parser.add_argument('--unixnu', required=True, type=Path, help='UniXNU core source root')
    parser.add_argument('--public-key', required=True, type=Path, help='Ed25519 public PEM, never a signing key')
    parser.add_argument('--debs', type=Path, help='optional cache of the locked Ubuntu package downloads')
    parser.add_argument('--no-download', action='store_true', help='require all packages in the local cache')
    parser.add_argument('--offline', type=Path, help='signed update folder to stage and verify, no activation')
    parser.add_argument('--provision', type=Path, help='signed loader and Linux kit to stage and verify')
    parser.add_argument('--operator', action='store_true', help='allow manual confirmation UI, no automatic install')
    parser.add_argument('--first-install', action='store_true', help='enable the OPD2513 stock installation UI')
    parser.add_argument('--apfs-tools', type=Path, help='output directory of apfs_tools.py')
    parser.add_argument('--volume-tools', action='store_true',
                        help='offline unified disk rehearsal only, no RAM transfer or installation inputs')
    parser.add_argument('--local-parts', type=Path, help='private local rebuild inputs, never for distribution')
    parser.add_argument('--reference', type=Path, help='local onepluspad-2pro-macos v0.16.0 checkout')
    parser.add_argument('--resident', action='store_true', help='staging a resident maintenance environment')
    parser.add_argument('--usb-host-public', type=Path, help='optional USB diagnostics host public key (read-only RAM only)')
    parser.add_argument('--output', required=True, type=Path, help='new .cpio.lz4 file')
    args = parser.parse_args()
    check_mode(args)
    check(platform.machine() == 'aarch64' and sys.version_info[:2] == (3, 12), 'requires Ubuntu 24.04 arm64')
    check(re.fullmatch('[A-Za-z0-9._+-]{1,64}', args.kernel_release), 'invalid release')
    check(not os.path.lexists(args.output), 'output exists')
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix='iceland-build-') as tmp:
        root, pkgs = Path(tmp) / 'root', Path(tmp) / 'packages'
        locked_packages(pkgs, args.debs or Path(tmp) / 'debs', online=bool(args.apfs_tools),
                        download=not args.no_download)
        userspace(root, pkgs, args)
        hardware(root, args)
        scripts(root, args)
        verify(root)
        os.umask(0o077)
        pack(root, args.output)


if __name__ == '__main__':
    main()
