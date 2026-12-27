# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Runs only in the newly staged, device-free arm64 root."""
import ctypes
from pathlib import Path
import hashlib
import runpy
import ssl
import socket
import subprocess
import tempfile
from PIL import Image, ImageDraw, ImageFont
import iceland_layout
import packed_ramdisk
import iceland_center
import iceland_update
import iceland_screen
import iceland_wifi
import iceland_clock
import iceland_diag
assert not (iceland_diag.PUBLIC.exists() and iceland_diag.OPERATOR.exists())
assert hasattr(socket, 'SO_BINDTODEVICE') and socket.has_ipv6
from dual_sys import gpt

for name in ('IW','IP','WPA','CLI','DHCP','HOOK'):
    assert Path(getattr(iceland_wifi,name)).is_file(),name
assert iceland_layout.GPT is gpt.GPT and iceland_layout.packed is packed_ramdisk
assert ctypes.sizeof(ctypes.c_void_p) == 8
assert ssl.create_default_context().cert_store_stats()['x509_ca'] > 80
assert 'OpenSSL 3.' in ssl.OPENSSL_VERSION
assert b'pkeyutl' in subprocess.check_output(['openssl', 'list', '-commands'])
assert len(hashlib.pbkdf2_hmac('sha1', b'public-test', b'example', 4096, 32)) == 32
assert socket.AF_UNIX and socket.AF_NETLINK
assert b'nl80211' in subprocess.run(['wpa_supplicant', '-h'], capture_output=True).stdout
if Path('/opt/iceland/tablet.py').exists():
    import tablet
    import iceland_rebuild
    if Path('/opt/UniXNU/kits/XnuPrelink').exists():
        iceland_rebuild.link.sources()
        print('PASS pinned local kernel linker and profile')
    first = Path('/etc/iceland/first-install')
    marker = Path('/etc/iceland/volume-tools')
    if marker.exists():
        assert first.read_bytes() == marker.read_bytes() == b'OPD2513-volume-offline-v1'
        assert not iceland_diag.OPERATOR.exists() and not iceland_diag.PUBLIC.exists()
        assert not iceland_center.operator_enabled()
    if first.exists():
        import iceland_online, iceland_local, iceland_apple, iceland_account
        iceland_local.check_tools()
        assert not marker.exists() or iceland_online.tools()
        if iceland_online.tools():
            iceland_account.check_tools()
            iceland_apple.preflight()
            if marker.exists():
                import iceland_store as store
                import iceland_volume as volume
                import iceland_volume_files
                import iceland_volume_map
                import iceland_volume_mount
                import iceland_volume_cache
                import iceland_volume_prepare
                from unixnu import udif
                assert callable(udif.Image) and callable(iceland_volume_cache.prepare_from_apple)
                import iceland_volume_update
                assert not iceland_online.available()
                assert callable(iceland_volume_files.verify_preboot)
                assert iceland_volume_map.HEADER[:8] == b'ICEMAP01'
                assert iceland_volume_mount.options('main', 0, write=False) == 'ro,vol=0,nodev,nosuid,noexec'
                for tool in volume.TOOLS:
                    volume.check_tool(Path('/opt/iceland/bin') / tool, tool)
                with volume.reference(Path('/opt/iceland')) as sd:
                    assert sd.store_header(store.PAGES, 0) == store.store_header(store.PAGES, 0)
                    assert sd.StoreUpdate.STEPS == iceland_volume_update.STEPS
                    assert sd.volume_tools().ROLES['D'] == 64
                    with tempfile.TemporaryDirectory(dir='/tmp') as folder:
                        disk, seed = Path(folder) / 'disk', Path(folder) / 'seed'
                        with disk.open('xb') as stream:
                            stream.truncate(volume.DISK)
                            for pos, data in sd.gpt(volume.DISK):
                                stream.seek(pos)
                                stream.write(data)
                        volume.verify_gpt(sd, disk)
                        sd.empty_seed(seed, volume.DISK)
                        assert seed.read_bytes() == iceland_volume_prepare.SEED
                print('PASS offline volume modules, APFS tools and pinned store/update interfaces')
            # A synthetic uncompressed LZFSE block exercises the actual loader
            # and C ABI. No network, system archive or account is needed here.
            sample = b'Iceland OPD2513'
            packet = b'bvx-' + len(sample).to_bytes(4, 'little') + sample + b'bvx$'
            decode = runpy.run_path(str(iceland_apple.HELPER))['_Lzfse']()
            assert decode(packet, len(sample)) == sample
            print('PASS APFS and Apple component dependencies, synthetic LZFSE decode')
            # The chroot has neither /proc nor any devices. Use an explicit
            # test container UUID, a sparse regular file and no mount calls.
            import iceland_clean
            with tempfile.TemporaryDirectory(dir='/tmp') as scratch:
                raw, dbr = Path(scratch) / 'test.raw', Path(scratch) / 'test.dbr'
                with raw.open('xb') as stream:
                    stream.truncate(iceland_layout.DATA_BYTES)
                subprocess.run([iceland_account.MKAPFS, '-L', 'Data', '-U',
                                '00000000-0000-4000-8000-000000000001', '-u',
                                iceland_clean.VOLUME_UUID, raw], check=True, timeout=30)
                subprocess.run([iceland_account.APFSCK, '-c', raw], check=True, timeout=30)
                packed_ramdisk.pack(raw, dbr)
                blob = dbr.read_bytes()
                iceland_account._verify_pack(raw, blob)
                iceland_clean._unpack(blob)
            print('PASS disposable 283 GiB APFS geometry, clean checkpoint and sparse round trip')
        else:
            print('Offline media only. Live installation dependencies not packaged.')
    view = tablet.App(preview=True)
    assert not view.operator
    for version in (32, 37):
        line = tablet.system_line(dict(view.model, active=version))
        assert tablet.font(26).getlength(line) <= tablet.SYSTEM_WIDTH
    print('PASS both partition capacities fit with the packaged Chinese font')
    width, height = 1696, 1200
    for page in (tablet.HOME,tablet.WIFI,tablet.VERSIONS,tablet.REVIEW,tablet.DONE):
        view.page = page
        canvas = view.draw()
        assert canvas.size == (width, height) and canvas.mode == 'RGB'
    example = view.model["layout"]
    for profile, android in (("unqualified", 188 << 30), ("insufficient", None)):
        plan = dict(profile=profile, android_bytes=android, macos_bytes=300 << 30,
                    old_android_bytes=(488 if android else 224) << 30)
        view.page = tablet.HOME
        view.model = dict(capacity_only=True, layout=plan)
        view.rows = tablet.first.checklist(view.model)
        assert view.draw().size == (width, height)
        assert {cmd for _, cmd in view.hits} == {"probe", "reboot"} and not view.writable()
    print('PASS capacity preview for unqualified and insufficient storage')
    view.model = dict(fresh=True, unlocked=False, layout=example)
    view.rows = tablet.first.checklist(view.model)
    view.page = tablet.VERSIONS
    view.choice = 'direct'
    view.draw()
    assert {'field-name', 'field-password', 'field-repeat'} <= {key for _, key in view.hits}
    view.choice = 'local'
    for page in (tablet.HOME,tablet.WIFI,tablet.VERSIONS,tablet.REVIEW,tablet.DONE):
        view.page = page
        assert view.draw().size == (width,height)
        assert not any(cmd in tablet.WRITES for _,cmd in view.hits)
    view.ssid = 'Test'
    canvas = view.draw()
    screen = iceland_screen.Screen.__new__(iceland_screen.Screen)
    screen.width, screen.height = width, height
    screen._w, screen._h, screen._offset, screen._stride = 3392, 2400, 0, 3392*4
    screen._order, screen._fb, screen._cursor = 'BGRA', bytearray(3392*2400*4), None
    screen.show(canvas)
    assert any(screen._fb) and len(screen._fb) == 3392*2400*4
    print('PASS guided workflow and maintenance, keyboard, 3392x2400 memory framebuffer')
if Path('/opt/offline').exists():
    iceland_update.verify('/opt/offline', current=0)
    print('PASS signed offline macOS package')
if Path('/opt/provision').exists():
    iceland_center.provision_files('/opt/provision', '/etc/iceland/update.pub')
    print('PASS signed maintenance package')
font = ImageFont.truetype('/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc', size=48, index=2)
assert font.getname()[0] == 'Noto Sans CJK SC'
image = Image.new('RGB', (480, 120))
ImageDraw.Draw(image).text((20, 8), '维护中心 • 只读', font=font, fill='white')
assert image.getbbox() and len(image.tobytes('raw', 'BGRX')) == 480 * 120 * 4
for source in Path('/opt').rglob('*.py'):
    compile(source.read_bytes(), str(source), 'exec')
for path in ('/etc/udhcpc/default.script', '/usr/share/udhcpc/default.script'):
    configure = runpy.run_path(path)['configure']
    calls = []
    resolv = Path('/tmp/check-dns')
    params = dict(interface='wlan0', ip='192.0.2.9', subnet='255.255.255.0', router='192.0.2.1', dns='192.0.2.2')
    configure('bound', params, lambda cmd, **kw: calls.append(cmd), resolv)
    assert len(calls) == 3 and '192.0.2.9/24' in calls[1] and resolv.read_text() == 'nameserver 192.0.2.2\n'
    try:
        configure('renew', dict(params, dns='bad.invalid'), lambda cmd, **kw: calls.append(cmd), resolv)
    except ValueError:
        pass
    else:
        raise AssertionError('malformed DNS accepted')
    assert len(calls) == 3
    resolv.unlink()
print('PASS arm64 Python, Pillow/FreeType SC, ctypes, TLS trust roots, pkeyutl, layout, DHCP validation')
