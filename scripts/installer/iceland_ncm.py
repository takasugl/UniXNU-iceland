# SPDX-License-Identifier: BSD-2-Clause-Patent
"""One link-local USB NCM interface for the OPD2513 RAM diagnostic server.

No device access on import. The caller owns the server, authorization and
lifetime. Never switch a port to peripheral mode or detach another gadget.
"""
import os
from pathlib import Path
import platform
import re
import subprocess
import threading
import time

HOST_MAC = '02:49:43:45:02:01'
DEVICE_MAC = '02:49:43:45:02:02'
SERIAL = 'ICELAND-USB-DIAG-02'
ADDRESS = 'fe80::2'
_SYS = Path('/sys')
_PROC = Path('/proc')
_NAME = 'iceland-diag'
_FUNCTION = 'ncm.usb0'
_IFNAME = 'iceusb%d'
_IP = '/usr/sbin/ip'
_LOCK = threading.Lock()


class NCMError(RuntimeError):
    """Short diagnostic stage, without returning raw subprocess output."""


def _require(ok, msg):
    if not ok:
        raise NCMError(msg)


def _run(*args):
    subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=5, check=True)


def _read(path):
    # gether_get_*_addr() in this kernel returns the terminating NUL too.
    return path.read_text(encoding='ascii').rstrip('\n\0')


def _write(path, value):
    path.write_text(value + '\n', encoding='ascii')


def _mount_type(path):
    matches = [row.split(' - ', 1)[1].split()[0]
               for row in (_PROC / 'self/mountinfo').read_text().splitlines()
               if row.split()[4] == str(path)]
    _require(len(matches) <= 1, 'ambiguous mount')
    return matches[0] if matches else None


def _configfs():
    _require(platform.system() == 'Linux' and platform.machine() in ('aarch64', 'arm64')
             and os.geteuid() == 0, 'requires Linux arm64 maintenance environment')
    compatible = (_SYS / 'firmware/devicetree/base/compatible').read_bytes().split(b'\0')
    _require(b'oneplus,iceland-cn' in compatible and b'qcom,kaanapali' in compatible,
             'unexpected device tree')
    _require(_mount_type('/') in ('rootfs', 'ramfs', 'tmpfs') and _mount_type('/run') == 'tmpfs',
             'requires maintenance RAM root')
    mount = _SYS / 'kernel/config'
    if _mount_type(mount) is None:
        _run('/bin/mount', '-t', 'configfs', 'configfs', str(mount))
    _require(_mount_type(mount) == 'configfs', 'configfs unavailable')
    return mount / 'usb_gadget'


def _controller():
    # dwc3-qcom uses the DT platform device as the UDC parent. Allow
    # asynchronous probe, but refuse a different controller or a USB hub.
    for _ in range(75):
        devices = list((_SYS / 'class/udc').glob('*'))
        if devices:
            _require(len(devices) == 1 and 'a600000.usb' in devices[0].resolve(strict=True).parts,
                     'unexpected USB controller')
            udc = devices[0]
            if (udc / 'gadget').is_dir():
                return udc
        time.sleep(0.2)
    raise NCMError('no peripheral controller')


def _create(gadget):
    gadget.mkdir()
    for key, value in [('idVendor', '0x1d6b'), ('idProduct', '0x0104'),
                       ('bcdUSB', '0x0200'), ('bcdDevice', '0x0100')]:
        _write(gadget / key, value)
    strings = gadget / 'strings/0x409'
    strings.mkdir()
    _write(strings / 'serialnumber', SERIAL)
    _write(strings / 'manufacturer', 'Linux')
    _write(strings / 'product', 'Iceland USB Diagnostics')
    config = gadget / 'configs/c.1'
    config.mkdir()
    (config / 'strings/0x409').mkdir(parents=True)
    _write(config / 'strings/0x409/configuration', 'USB network')
    _write(config / 'MaxPower', '250')
    function = gadget / 'functions' / _FUNCTION
    function.mkdir()
    # u_ether.c requires exactly one %d. All these attributes are locked
    # as soon as configfs creates a link from the configuration.
    _write(function / 'ifname', _IFNAME)
    _write(function / 'host_addr', HOST_MAC)
    _write(function / 'dev_addr', DEVICE_MAC)
    (config / _FUNCTION).symlink_to(function)


def _verify(gadget):
    config = gadget / 'configs/c.1'
    function = gadget / 'functions' / _FUNCTION
    _require(not gadget.is_symlink() and not function.is_symlink() and
             list((gadget / 'configs').iterdir()) == [config] and
             list((gadget / 'functions').iterdir()) == [function] and
             [p for p in config.iterdir() if p.is_symlink()] == [config / _FUNCTION] and
             (config / _FUNCTION).samefile(function) and
             _read(gadget / 'strings/0x409/serialnumber') == SERIAL and
             int(_read(gadget / 'idVendor'), 0) == 0x1d6b and
             int(_read(gadget / 'idProduct'), 0) == 0x0104 and
             _read(function / 'host_addr').lower() == HOST_MAC and
             _read(function / 'dev_addr').lower() == DEVICE_MAC,
             'unexpected diagnostic gadget')
    return function


def _interface(udc, function):
    # f_ncm.c registers the netdev inside ncm_bind(), not on mkdir.
    # Never assume usb0, or accept an arbitrary interface with a matching MAC.
    iface = _read(function / 'ifname')
    _require(re.fullmatch(r'iceusb[0-9]{1,9}', iface), 'unexpected NCM interface')
    net = _SYS / 'class/net' / iface
    _require(_read(udc / 'function') == _NAME and
             (net / 'device').samefile(udc / 'gadget') and
             _read(net / 'address').lower() == DEVICE_MAC, 'NCM interface not owned by gadget')
    return iface


def _address_ready(iface, index):
    for row in (_PROC / 'net/if_inet6').read_text().splitlines():
        addr, idx, prefix, scope, flags, name = row.split()
        if (name == iface and int(idx, 16) == index and int(prefix, 16) == 64 and
                addr == 'fe800000000000000000000000000002' and int(scope, 16) == 0x20 and
                not int(flags, 16) & 0x48):  # IFA_F_TENTATIVE | IFA_F_DADFAILED
            return True
    return False


def _setup():
    root = _configfs()
    udc = _controller()
    gadget = root / _NAME
    owner = _read(udc / 'function')
    _require(owner in ('', _NAME), 'USB controller already in use')
    if not gadget.exists():
        _require(not owner, 'USB controller already in use')
        _create(gadget)
    function = _verify(gadget)
    current = _read(gadget / 'UDC')
    if not current:
        name = _read(function / 'ifname')
        _require(not owner and (name == _IFNAME or re.fullmatch(r'iceusb[0-9]{1,9}', name)),
                 'unexpected NCM binding')
        _write(gadget / 'UDC', udc.name)
    _require(_read(gadget / 'UDC') == udc.name, 'different USB controller')
    iface = _interface(udc, function)
    net = _SYS / 'class/net' / iface
    index = int(_read(net / 'ifindex'))
    # Do not accept a host-provided router or default route on the
    # diagnostic link. Keep the tablet's wireless settings intact.
    for key in ('accept_ra', 'autoconf', 'accept_redirects'):
        _write(_PROC / 'sys/net/ipv6/conf' / iface / key, '0')
    _run(_IP, 'link', 'set', 'dev', iface, 'up')
    _run(_IP, '-6', 'addr', 'replace', ADDRESS + '/64', 'dev', iface, 'nodad')
    _require(_interface(udc, function) == iface and _address_ready(iface, index),
             'USB link-local address unavailable')
    return iface


def setup():
    """Return the actual verified interface. Repeated calls never unbind it."""
    try:
        with _LOCK:
            return _setup()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise NCMError('USB NCM setup failed') from exc
