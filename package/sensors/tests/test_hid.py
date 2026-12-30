# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Run the synthetic ALS HID tests in a temporary directory."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class AlsHidTest(unittest.TestCase):
    def test_event_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / 'hid'
            subprocess.run([os.environ.get('CXX', 'c++'), '-std=c++17', '-O2',
                            '-Wall', '-Wextra', '-Werror', Path(__file__).with_suffix('.cpp'),
                            '-o', exe], check=True)
            subprocess.run([exe], check=True)

    def test_c_client(self):
        client = '''#include "IcelandAlsHid.h"
void test(void) {
    iceland_als_hid_init();
    iceland_als_online(true);
    iceland_als_sample(64000u);
    iceland_als_online(false);
}
'''
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra',
                        '-Werror', '-fsyntax-only', '-I', Path(__file__).resolve().parents[1],
                        '-x', 'c', '-'], input=client, text=True, check=True)


if __name__ == '__main__':
    unittest.main()
