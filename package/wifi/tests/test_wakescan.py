# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the board's scan callbacks against a synthetic station, without hardware."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class WakeScan(unittest.TestCase):
    def test_callbacks(self):
        directory = Path(__file__).resolve().parents[1]
        source = (directory / 'IcelandWifiNet.cpp').read_text()
        callbacks = source[source.index('void on_scan_done('):source.index('void on_connect_done(')]
        callbacks += source[source.index('extern "C" void iceland_wifi_net_sleep('):]
        self.assertNotIn('IOSleep(', callbacks)
        self.assertNotIn('nw_wifi_disconnect(', callbacks)
        self.assertNotIn('nw_wifi_power(', callbacks)
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            (root / 'callbacks.inc').write_text(callbacks)
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra',
                            '-Werror', '-O2', '-I', directory, '-I', root,
                            Path(__file__).with_suffix('.cpp'), '-o', root / 'test'], check=True)
            subprocess.run([root / 'test'], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main()
