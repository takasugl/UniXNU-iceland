# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline Wi-Fi backend tests. All process starts, commands and radio I/O are mocked."""
from pathlib import Path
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
