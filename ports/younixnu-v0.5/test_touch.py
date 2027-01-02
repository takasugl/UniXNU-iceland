# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check the actual generated HID device source in a prepared v0.5 workspace."""
from pathlib import Path
import runpy
import unittest


class TouchTest(unittest.TestCase):
    def test_split_input(self):
        touch = Path('external/drivers/IcelandTouch')
        probe = (touch / 'IcelandHidProbe.cpp').read_text()
        source = (touch / 'vendor/ShengHidInput/NativeHidInput.cpp').read_text()
        generate = runpy.run_path(str(touch / 'build_touch.py'))['with_pogo_reports']
        patched = generate(source, self.assertTrue)
        self.assertIn('unsigned split = 1', probe)
        self.assertIn('unsigned split = 1', patched)
        self.assertIn('touchEnabled=!touchOnly && split != 1 &&', patched)
        self.assertIn('startInput(native_hid_input_allocate(), parent, &keyboardDevice)', probe)
        self.assertIn('startInput(touch, parent, &screenDevice)', probe)
        self.assertIn('split == 1u && touchHid == 1u', probe)
        self.assertEqual(probe.count('iceland_input_boost(260u)'), 2)
        self.assertEqual(patched.count('#include "PogoMouse.inc"'), 1)


if __name__ == '__main__':
    unittest.main()
