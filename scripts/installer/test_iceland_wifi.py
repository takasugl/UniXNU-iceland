# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline Wi-Fi backend tests. All process starts, commands and radio I/O are mocked."""
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import iceland_wifi as wifi


def bss(name, signal=-59, auth='PSK', pair='CCMP', private=True):
    data = (f'BSS 00:11:22:33:44:55(on wlan0)\n\tcapability: ESS '
            f'{"Privacy" if private else ""} (0x0411)\n\tsignal: {signal}.00 dBm\n\tSSID: {name}\n')
    if auth:
        data += (f'\tRSN:\t * Version: 1\n\t\t * Group cipher: CCMP\n'
                 f'\t\t * Pairwise ciphers: {pair}\n\t\t * Authentication suites: {auth}\n')
    return data.encode()


class WifiProbeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.net = root / 'class/net'
        self.net.mkdir(parents=True)
        compat = root / 'firmware/devicetree/base/compatible'
        compat.parent.mkdir(parents=True)
        compat.write_bytes(b'oneplus,iceland-cn\0qcom,kaanapali\0')
        info = root / 'mountinfo'
        info.write_text('7 1 0:8 / /run rw - tmpfs tmpfs rw\n')
        for target in (patch.object(wifi, '_SYS', root), patch.object(wifi, '_MOUNTINFO', info),
                       patch.object(wifi.platform, 'system', return_value='Linux'),
                       patch.object(wifi.platform, 'machine', return_value='aarch64'),
                       patch.object(wifi, '_run'), patch.object(wifi, '_spawn'), patch.object(wifi.time, 'sleep')):
            target.start()
            self.addCleanup(target.stop)

    def test_initramfs_includes_ipcr_before_firmware(self):
        # A modinfo dependency-only build can pass with no QRTR/MHI endpoint.
        linux = Path(__file__).resolve().parent / 'linux'
        builder = runpy.run_path(str(linux / 'make_rootfs.py'))
        names = [m.replace('-', '_') for m in builder['MODULES']]
        self.assertEqual(builder['WLAN_ALIASES']['qrtr_mhi'], 'mhi:IPCR')
        self.assertTrue(builder['WLAN_ALIASES'].keys() <= set(names))
        init = (linux / 'init').read_text().replace('\\\n', ' ')
        self.assertLess(init.index('load qrtr '), init.index(') &'))
        sequence = init.split('for mod in rfkill ', 1)[1].split(';', 1)[0].split()
        for order in (names, sequence):
            self.assertLess(order.index('mhi'), order.index('qrtr_mhi'))
            self.assertLess(order.index('qrtr_mhi'), order.index('ath12k'))
            self.assertLess(order.index('ath12k'), order.index('ath12k_wifi7'))
        self.assertLess(names.index('qrtr'), names.index('qrtr_mhi'))

    def test_driver_stage_codes_are_short_and_safe(self):
        def expect(code):
            with self.assertRaises(wifi.WifiError) as caught:
                wifi._interface()
            message = str(caught.exception)
            self.assertTrue(message.startswith(code), message)
            self.assertLessEqual(len(message), 36)
            self.assertNotIn('private', message)

        for name in ('qrtr', 'rfkill', 'pwrseq_qcom_wcn', 'pci_pwrctrl_pwrseq', 'mhi',
                     'cfg80211', 'mac80211', 'ath12k', 'ath12k_wifi7'):
            (wifi._SYS / 'module' / name).mkdir(parents=True)
        expect('W01 未加载 qrtr_mhi')
        (wifi._SYS / 'module/qrtr_mhi').mkdir()
        chip = wifi._SYS / 'bus/pci/devices/private'
        chip.mkdir(parents=True)
        expect('W07')
        (chip / 'vendor').write_bytes(b'0x17cb\n')
        (chip / 'device').write_bytes(b'0x1107\n')
        expect('W02')
        (chip / 'device').write_bytes(b'0x110e\n')
        expect('W03')
        (chip / 'driver').mkdir()
        expect('W04')
        channel = wifi._SYS / 'bus/mhi/devices/private_IPCR'
        channel.mkdir(parents=True)
        expect('W05')
        driver = wifi._SYS / 'bus/mhi/drivers/qcom_mhi_qrtr'
        driver.mkdir(parents=True)
        (channel / 'driver').symlink_to(driver)
        expect('W06')
        self.assertEqual(wifi.status(), '')
        wifi.time.sleep.assert_not_called()
        wifi._run.assert_not_called()
        wifi._spawn.assert_not_called()

    def test_scan_waits_only_for_interface(self):
        (self.net / 'lo').mkdir()
        with self.assertRaisesRegex(wifi.WifiError, 'W01'):
            wifi.scan()
        self.assertEqual(wifi.time.sleep.call_count, 15)
        wifi._run.assert_not_called()
        wifi.time.sleep.reset_mock()
        wifi.time.sleep.side_effect = lambda _: (self.net / 'wlan0/phy80211').mkdir(parents=True)
        wifi._run.side_effect = [b'', bss('Example')]
        self.assertEqual(wifi.scan()[0]['ssid'], 'Example')
        self.assertEqual(wifi._run.call_count, 2)
        wifi._run.assert_called_with([wifi.IW, 'dev', 'wlan0', 'scan'], 20)
        wifi.time.sleep.assert_called_once()
        (self.net / 'wlp1s0/phy80211').mkdir(parents=True)
        with self.assertRaisesRegex(wifi.WifiError, '多个无线接口'):
            wifi.scan()
        wifi._spawn.assert_not_called()


class WifiTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        for key, value in [('_RUN', self.tmp), ('_interface', Mock(return_value='wlan0')),
                           ('_run', Mock(return_value=b'')), ('_spawn', Mock()), ('_active', None)]:
            target = patch.object(wifi, key, value)
            target.start()
            self.addCleanup(target.stop)
        self.addCleanup(wifi._stop)

    def test_scan(self):
        data = (bss('Example', -75) + bss('Example', -37, 'PSK SAE') +
                bss(r'\xe5\xae\xb6\xe9\x87\x8c', -43) + bss('') + bss(r'\x00') +
                bss(r'bad\xff') + bss(r'\x5cx41', -57) + bss('x' * 33))
        wifi._run.side_effect = [b'', data]
        self.assertEqual(wifi.scan(), [
            dict(ssid='Example', security=wifi.WPA2, signal=-37),
            dict(ssid='家里', security=wifi.WPA2, signal=-43),
            dict(ssid=r'\x41', security=wifi.WPA2, signal=-57),
        ])
        wifi._spawn.assert_not_called()

    def test_same_name_per_band_and_security(self):
        def radio(freq, signal, auth='PSK'):
            return bss('Example', signal, auth).replace(b'capability:', f'freq: {freq}\n\tcapability:'.encode())

        rows = wifi._parse_scan(radio(2412, -33) + radio('5745.0', -56) + radio(5180, -50) +
                                radio(5180, -66) + radio(5220, -53, 'SAE'))
        self.assertEqual([(wifi.band(n), n['signal'], n['security']) for n in rows],
                         [('2.4 GHz', -33, wifi.WPA2), ('5 GHz', -50, wifi.WPA2),
                          ('5 GHz', -53, 'WPA3-Personal')])
        self.assertEqual(rows[1]['freqs'], (5180, 5745))
        cfg = wifi._config('Example', 'test-only', wifi.WPA2, rows[1]['freqs'])
        self.assertIn(b'    freq_list=5180 5745\n', cfg)
        self.assertNotIn(b'2412', cfg.split(b'freq_list=')[1])
        self.assertNotIn(b'freq_list', wifi._config('Example', 'test-only', wifi.WPA2))

    def test_invalid_selection_fails_before_io(self):
        for values in [(2412, 5180), (0,), (None,), ('5180\nfoo=1',), (True,), ('5745',), (12345,)]:
            with self.assertRaises(wifi.WifiError):
                wifi.connect('Example', 'test-only', wifi.WPA2, freqs=values)
        wifi._interface.assert_not_called()

    def test_link_only_reports_connected_band(self):
        wifi._run.side_effect = [b'Connected to (example)\n\tfreq: 5805.0\n',
                                 b'Connected to (example)\n\tfreq: 2437\n', b'Not connected.\n',
                                 b'Connected to (example)\n\tSSID: freq: 5805\n']
        self.assertEqual([wifi.connected_band() for _ in range(4)], ['5 GHz', '2.4 GHz', '', ''])

    def test_no_open_legacy_enterprise_or_sae_fallback(self):
        data = (bss('same', -41, '', private=False) + bss('same', -60) +
                bss('enterprise', -51, 'IEEE 802.1X') + bss('sae', -55, 'SAE') +
                bss('old', -65, 'PSK', 'TKIP') + bss('owe', -70, 'OWE') +
                bss('legacy', -75, '').replace(b'\n\tSSID:', b'\n\tWPA: foo\n\tSSID:'))
        kinds = [network['security'] for network in wifi._parse_scan(data)]
        self.assertEqual(kinds, ['Open', '802.1X', 'WPA3-Personal', wifi.WPA2, 'RSN', 'OWE', 'WPA'])
        for kind in set(kinds) - {wifi.WPA2}:
            with self.assertRaisesRegex(wifi.WifiError, 'WPA2'):
                wifi.connect('same', 'secret123', kind)
        wifi._run.assert_not_called()
        wifi._spawn.assert_not_called()

    def test_invalid_fields_before_radio_io(self):
        for name, password in (('a\nkey=1', '12345678'), ('', '12345678'), ('家' * 11, '12345678'),
                               ('AP', 'short'), ('AP', '12345678\n'), ('AP', 'x' * 64)):
            with self.assertRaises(wifi.WifiError):
                wifi.connect(name, password, wifi.WPA2)
        wifi._interface.assert_not_called()

    def test_safe_config_and_dhcp(self):
        name, password = 'x";echo 你好', 'a word"!$"'
        supplicant, dhcp = Mock(), Mock()
        supplicant.poll.return_value = dhcp.poll.return_value = None
        configs = []

        def spawn(args):
            self.assertNotIn(name, str(args))
            self.assertNotIn(password, str(args))
            if args[0] == wifi.WPA:
                path = Path(args[args.index('-c') + 1])
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                configs.append(path.read_text())
                return supplicant
            self.assertEqual(args[0], wifi.DHCP)
            self.assertIn(wifi.HOOK, args)
            return dhcp

        wifi._spawn.side_effect = spawn
        wifi._run.side_effect = [b'', b'', b'wpa_state=COMPLETED\n',
                                 b'3: wlan0 inet 192.0.2.23/24 scope global\n', b'wpa_state=COMPLETED\n']
        self.assertEqual(wifi.connect(name, password, wifi.WPA2), '192.0.2.23')
        self.assertNotIn(name, configs[0])
        self.assertNotIn(password, configs[0])
        self.assertIn(f'ssid={name.encode().hex()}', configs[0])
        self.assertIn('proto=RSN', configs[0])
        self.assertIn('key_mgmt=WPA-PSK', configs[0])
        self.assertRegex(configs[0], r'psk=[a-f0-9]{64}\n')
        self.assertFalse(list(self.tmp.rglob('network')))
        wifi._stop()
        dhcp.terminate.assert_called_once()
        supplicant.terminate.assert_called_once()
        self.assertFalse(list(self.tmp.iterdir()))

    def test_timeout_cleans_failed_session(self):
        session = Mock()
        session.poll.return_value = None
        wifi._spawn.return_value = session
        wifi._run.side_effect = [b'', b'', b'ssid=example\nwpa_state=ASSOCIATING\n']
        with patch.object(wifi.time, 'monotonic', side_effect=[100, 127]):
            with self.assertRaisesRegex(wifi.WifiError, '认证超时'):
                wifi.connect('example', 'secret123', wifi.WPA2)
        self.assertEqual(wifi._spawn.call_count, 1)
        self.assertFalse(list(self.tmp.iterdir()))
        session.terminate.assert_called_once()

    def test_dhcp_failure(self):
        supplicant, dhcp = Mock(), Mock()
        supplicant.poll.return_value = None
        dhcp.poll.return_value = 1
        wifi._spawn.side_effect = [supplicant, dhcp]
        wifi._run.side_effect = [b'', b'', b'wpa_state=COMPLETED\n']
        with self.assertRaisesRegex(wifi.WifiError, 'DHCP'):
            wifi.connect('example', 'secret123', wifi.WPA2)
        supplicant.terminate.assert_called_once()
        self.assertFalse(list(self.tmp.iterdir()))

    def test_status_and_safe_errors(self):
        wifi._run.side_effect = [b'Not connected.\n', b'Connected to 00:11\n',
                                 b'3: wlan0 inet 192.0.2.5/24\n',
                                 subprocess.CalledProcessError(1, ['secret'])]
        self.assertEqual(wifi.status(), '')
        self.assertEqual(wifi.status(), '192.0.2.5')
        with self.assertRaises(wifi.WifiError) as error:
            wifi.scan()
        self.assertNotIn('secret', str(error.exception))
        wifi._spawn.assert_not_called()


if __name__ == '__main__':
    unittest.main()
