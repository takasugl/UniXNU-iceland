# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 maintenance Wi-Fi. No scan or association at import or startup.

Own only our two foreground children. No NetworkManager profile, shell,
saved password, open-network fallback or credential-bearing command line.
"""
import atexit
import hashlib
from ipaddress import IPv4Address
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import threading
import time

IW = '/usr/sbin/iw'
IP = '/usr/sbin/ip'
WPA = '/usr/sbin/wpa_supplicant'
CLI = '/usr/sbin/wpa_cli'
DHCP = '/bin/udhcpc'
HOOK = '/usr/share/udhcpc/default.script'
WPA2 = 'WPA2-Personal'
_RUN = Path('/run')
_SYS = Path('/sys')
_MOUNTINFO = Path('/proc/self/mountinfo')
_LOCK = threading.Lock()
_active = None


class WifiError(ValueError):
    """Safe to display. Never forward driver output, SSID or credential data."""


def _not_ready():
    """Give one short stage code without copying any live identifiers or kernel logs."""
    for module in ('qrtr', 'rfkill', 'pwrseq_qcom_wcn', 'pci_pwrctrl_pwrseq', 'mhi',
                   'qrtr_mhi', 'cfg80211', 'mac80211', 'ath12k', 'ath12k_wifi7'):
        if not (_SYS / 'module' / module).is_dir():
            return f'W01 未加载 {module}'
    try:
        chip = next((p for p in (_SYS / 'bus/pci/devices').iterdir()
                     if (p / 'vendor').read_bytes().strip() == b'0x17cb' and
                     (p / 'device').read_bytes().strip() == b'0x110e'), None)
        if not chip:
            return 'W02 PCIe 未发现 WCN7860'
        if not (chip / 'driver').is_dir():
            return 'W03 WCN7860 尚未绑定驱动'
        channels = list((_SYS / 'bus/mhi/devices').glob('*_IPCR'))
        if not channels:
            return 'W04 WCN7860 等待 MHI 通道'
        if not any((p / 'driver').resolve().name == 'qcom_mhi_qrtr' for p in channels):
            return 'W05 QRTR 尚未绑定 IPCR'
        return 'W06 QRTR 已绑定，等待无线接口'
    except OSError:
        return 'W07 无法读取无线驱动状态'


def _interface(*, wait=False):
    if platform.system() != 'Linux' or platform.machine() not in ('aarch64', 'arm64'):
        raise WifiError('仅支持平板的 Linux 维护环境')
    matches = (_SYS / 'firmware/devicetree/base/compatible').read_bytes().split(b'\0')
    if b'oneplus,iceland-cn' not in matches or b'qcom,kaanapali' not in matches:
        raise WifiError('设备型号不匹配')
    if not any(line.split()[4] == '/run' and ' - tmpfs ' in line
               for line in _MOUNTINFO.read_text().splitlines()):
        raise WifiError('缺少维护环境的临时内存目录')
    # A user can tap Scan before the asynchronous firmware probe finishes.
    # Status checks stay nonblocking. No association or scan is retried.
    for attempt in range(16 if wait else 1):
        if attempt:
            time.sleep(0.2)
        devices = [p.name for p in (_SYS / 'class/net').iterdir()
                   if re.fullmatch(r'wl[a-zA-Z0-9_.-]{1,13}', p.name) and (p / 'phy80211').exists()]
        if devices:
            break
    else:
        raise WifiError(_not_ready())
    if len(devices) != 1:
        raise WifiError('检测到多个无线接口，已停止操作')
    return devices[0]


def _run(args, timeout=3):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout, check=True).stdout


def _ssid(raw):
    # iw encodes non-ASCII and nonprintable octets as \xNN. Decode once;
    # e.g. a literal backslash followed by x41 must not become 'A'.
    value = re.sub(rb'\\x([a-fA-F0-9]{2})', lambda m: bytes([int(m[1], 16)]), raw)
    if 0 < len(value) <= 32:
        try:
            text = value.decode('utf-8')
        except UnicodeDecodeError:
            return None
        if text.isprintable():
            return text
    return None


def _security(lines):
    # Never infer WPA2 from the Privacy bit, WPS, WPA1 or another BSS.
    rsn = False
    fields = {}
    for line in lines:
        if line.startswith(b'RSN:'):
            rsn = True
            continue
        if rsn:
            if not line.startswith(b'* '):
                break
            key, sep, value = line[2:].partition(b':')
            if sep:
                fields[key] = value.split()
    if rsn:
        auth = fields.get(b'Authentication suites', [])
        if (b'PSK' in auth and b'CCMP' in fields.get(b'Pairwise ciphers', []) and
                fields.get(b'Group cipher') == [b'CCMP']):
            return WPA2
        if b'SAE' in auth:
            return 'WPA3-Personal'
        if b'OWE' in auth:
            return 'OWE'
        if any(b'802.1X' in name or b'EAP' in name for name in auth):
            return '802.1X'
        return 'RSN'
    if any(line.startswith(b'WPA:') for line in lines):
        return 'WPA'
    caps = next((line.split() for line in lines if line.startswith(b'capability:')), [])
    if not caps or b'Privacy' in caps:
        return 'WEP/Unknown'
    return 'Open'


BANDS = ('2.4 GHz', '5 GHz', '6 GHz')


def _band(mhz):
    if type(mhz) is int:
        if 2412 <= mhz <= 2484:
            return BANDS[0]
        if 4900 <= mhz < 5925:
            return BANDS[1]
        if 5925 <= mhz <= 7125:
            return BANDS[2]
    return ''


def _frequency(raw):
    match = re.search(rb'(?m)^[ \t]*freq: ([0-9]{4})(?:\.0+)?[ \t]*(?:MHz)?[ \t]*$', raw)
    return int(match[1]) if match else 0


def band(net):
    return _band(net['freqs'][0]) if net.get('freqs') else ''


def connected_band():
    """Read the associated frequency rather than assuming the selected radio won."""
    try:
        link = _run([IW, 'dev', _interface(), 'link'])
        if link.startswith(b'Connected to '):
            return _band(_frequency(link))
    except (WifiError, OSError, subprocess.SubprocessError):
        pass
    return ''


def _parse_scan(data):
    networks = {}
    for block in re.split(rb'(?m)^BSS ', data)[1:]:
        lines = [line.lstrip() for line in block.split(b'\n')]
        names = [line[6:] for line in lines if line.startswith(b'SSID: ')]
        strength = re.search(rb'(?m)^\s*signal: (-?\d{1,3})(?:\.\d+)? dBm', block)
        if len(names) != 1 or not strength:
            continue
        name = _ssid(names[0])
        if not name:
            continue
        freq = _frequency(block)
        radio = _band(freq)
        kind = _security(lines)
        net = networks.setdefault((name, kind, radio), dict(ssid=name, security=kind, signal=-999))
        net['signal'] = max(net['signal'], int(strength[1]))
        if radio:
            net['freqs'] = tuple(sorted({*net.get('freqs', ()), freq}))
    return sorted(networks.values(), key=lambda item: -item['signal'])


def scan():
    """List broadcast networks from strongest to weakest, in dBm."""
    with _LOCK:
        try:
            nic = _interface(wait=True)
            _run([IP, 'link', 'set', 'dev', nic, 'up'])
            return _parse_scan(_run([IW, 'dev', nic, 'scan'], 20))
        except (OSError, subprocess.SubprocessError):
            raise WifiError('Wi-Fi 扫描失败，请稍后重试') from None


def _address(nic):
    output = _run([IP, '-4', '-o', 'addr', 'show', 'dev', nic, 'scope', 'global'])
    for raw in re.findall(rb'\binet ([0-9.]+)/', output):
        try:
            address = IPv4Address(raw.decode('ascii'))
        except ValueError:
            continue
        if not (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local):
            return str(address)
    return ''


def status():
    """Return the associated interface's IPv4 or an empty string. No scan."""
    try:
        nic = _interface()
        if _run([IW, 'dev', nic, 'link']).startswith(b'Connected to '):
            return _address(nic)
    except (WifiError, OSError, subprocess.SubprocessError):
        pass
    return ''


def _config(ssid, password, security, freqs=()):
    if security != WPA2:
        raise WifiError('仅支持 WPA2 个人版（PSK + CCMP），不能连接此网络')
    if not isinstance(ssid, str) or not ssid.isprintable() or not 1 <= len(ssid.encode()) <= 32:
        raise WifiError('网络名称无效或超过 32 字节')
    if not isinstance(password, str):
        raise WifiError('请输入 WPA2 密码')
    if re.fullmatch('[0-9a-fA-F]{64}', password):
        psk = password.lower()
    elif re.fullmatch('[ -~]{8,63}', password):
        psk = hashlib.pbkdf2_hmac('sha1', password.encode('ascii'), ssid.encode(), 4096, 32).hex()
    else:
        raise WifiError('WPA2 密码须为 8 至 63 个可打印 ASCII 字符或 64 位十六进制密钥')
    # Keep roaming within the selected band's observed channels. Never feed
    # text from a beacon, command line or user field to the frequency parser.
    limit = ''
    if freqs:
        bands = {_band(n) for n in freqs}
        if len(bands) != 1 or '' in bands:
            raise WifiError('频段无效，请重新扫描')
        limit = '    freq_list=' + ' '.join(map(str, sorted(set(freqs)))) + '\n'
    # Hex SSID prevents config injection; only a derived PSK ever reaches tmpfs.
    return ('update_config=0\nnetwork={\n'
            f'{limit}    ssid={ssid.encode().hex()}\n    psk={psk}\n'
            '    proto=RSN\n    key_mgmt=WPA-PSK\n    pairwise=CCMP\n'
            '    group=CCMP\n    ieee80211w=1\n}\n').encode('ascii')


def _spawn(args):
    return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, close_fds=True)


class _Session:
    def __init__(self, nic):
        self.nic = nic
        self.tmp = tempfile.TemporaryDirectory(prefix='ice-wifi-', dir=_RUN)
        self.ctrl = str(Path(self.tmp.name) / 'ctrl')
        self.supplicant = self.dhcp = None

    def close(self):
        for process in (self.dhcp, self.supplicant):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
        self.tmp.cleanup()

    def _ready(self):
        if self.supplicant.poll() is not None:
            raise WifiError('Wi-Fi 服务无法启动，请检查驱动状态')
        try:
            lines = _run([CLI, '-p', self.ctrl, '-i', self.nic, 'status']).splitlines()
        except subprocess.CalledProcessError:
            return False
        return b'wpa_state=COMPLETED' in lines

    def start(self, config):
        file = Path(self.tmp.name) / 'network'
        try:
            fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(f'ctrl_interface={self.ctrl}\n'.encode() + config)
            self.supplicant = _spawn([WPA, '-D', 'nl80211', '-i', self.nic, '-c', str(file)])
            deadline = time.monotonic() + 25
            while not self._ready():
                if time.monotonic() >= deadline:
                    raise WifiError('Wi-Fi 认证超时，请检查密码、信号和加密方式')
                time.sleep(0.4)
        finally:
            file.unlink(missing_ok=True)
        # Remain in the foreground for lease renewal. The hook clears IPv4
        # on deconfig and validates all parameters before applying the lease.
        self.dhcp = _spawn([DHCP, '-f', '-n', '-R', '-t', '4', '-T', '3', '-i', self.nic, '-s', HOOK])
        deadline = time.monotonic() + 18
        while self.dhcp.poll() is None and time.monotonic() < deadline:
            address = _address(self.nic)
            if address and self._ready():
                return address
            time.sleep(0.4)
        raise WifiError('已通过 Wi-Fi 认证，但 DHCP 未能分配 IPv4 地址')


def _stop():
    global _active
    if _active is not None:
        _active.close()
        _active = None


def connect(ssid, password, security, *, freqs=()):
    """Join one explicitly selected WPA2-Personal network for this RAM session."""
    global _active
    config = _config(ssid, password, security, freqs)
    with _LOCK:
        try:
            nic = _interface()
            _stop()
            if _address(nic):
                raise WifiError('接口已有 IPv4 地址，已保留原网络配置')
            _run([IP, 'link', 'set', 'dev', nic, 'up'])
            session = _Session(nic)
            try:
                address = session.start(config)
            except BaseException:
                session.close()
                raise
            _active = session
            return address
        except (OSError, subprocess.SubprocessError):
            raise WifiError('Wi-Fi 服务或网络工具不可用，请稍后重试') from None


atexit.register(_stop)
