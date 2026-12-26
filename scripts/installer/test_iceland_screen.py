# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host tests of the Linux OPD2513 display and evdev adapters. No hardware access."""
import os
import struct
import time
import unittest
from iceland_screen import Screen, _EVENT, _Touch, _Mouse, _Pogo, _layout


def touch():
    return _Touch(1696, 1200, ((0, 33919), (0, 23999)))


def tap_start(device, x=16960, y=12000):
    for code, value in ((47, 1), (57, 2), (53, x), (54, y)):
        device.feed(3, code, value)
    device.feed(1, 330, 1)
    return device.feed(0, 0, 0)


def tap_end(device):
    device.feed(3, 57, -1)
    device.feed(1, 330, 0)
    return device.feed(0, 0, 0)


class Input(unittest.TestCase):
    def test_logical_landing(self):
        reader = touch()
        for x, y, expected in [(0, 0, (0, 0)), (33919, 23999, (1695, 1199)), (33919, 0, (1695, 0)),
                               (0, 23999, (0, 1199)), (16960, 12000, (848, 600))]:
            self.assertIsNone(tap_start(reader, x, y))
            self.assertEqual(tap_end(reader), expected)
            self.assertIsNone(reader.feed(0, 0, 0))

    def test_multitouch_does_not_activate(self):
        reader = touch()
        tap_start(reader)
        reader.feed(3, 47, 3)
        reader.feed(3, 57, 10)
        reader.feed(0, 0, 0)
        self.assertIsNone(tap_end(reader))
        reader.feed(3, 47, 1)
        self.assertIsNone(tap_end(reader))
        tap_start(reader)
        self.assertEqual(tap_end(reader), (848, 600))

    def test_drag_or_lost_events_cancel(self):
        reader = touch()
        tap_start(reader)
        reader.feed(3, 53, 20000)
        reader.feed(0, 0, 0)
        self.assertIsNone(tap_end(reader))
        tap_start(reader)
        reader.feed(0, 3, 0)
        self.assertIsNone(tap_end(reader))
        tap_start(reader)
        self.assertEqual(tap_end(reader), (848, 600))

    def test_axes_can_repeat_across_taps(self):
        reader = touch()
        tap_start(reader)
        tap_end(reader)
        reader.feed(3, 57, 12)
        reader.feed(3, 53, 600)
        reader.feed(0, 0, 0)
        self.assertEqual(tap_end(reader), (30, 600))

    def test_mouse(self):
        reader = _Mouse(1696, 1200)
        reader.feed(2, 0, -10000)
        reader.feed(2, 1, 12000)
        self.assertIsNone(reader.feed(1, 272, 1))
        self.assertEqual(reader.feed(1, 272, 0), (0, 1199))
        self.assertIsNone(reader.feed(1, 272, 0))
        reader.feed(1, 272, 1)
        reader.feed(2, 0, 100)
        self.assertIsNone(reader.feed(1, 272, 0))

    def test_evdev_packets(self):
        rd, wr = os.pipe()
        self.addCleanup(os.close, wr)
        self.addCleanup(os.close, rd)
        screen = Screen.__new__(Screen)
        screen._devices = {rd: ('mock', touch())}
        screen._frame = None
        screen._next_scan = time.monotonic() + 60
        self.assertIsNone(screen.poll(0))
        for k, c, v in [(3, 57, 2), (3, 53, 600), (3, 54, 800), (0, 0, 0)]:
            os.write(wr, _EVENT.pack(0, 0, k, c, v))
        self.assertIsNone(screen.poll(0))
        os.write(wr, _EVENT.pack(0, 0, 3, 57, -1) + _EVENT.pack(0, 0, 0, 0, 0))
        self.assertEqual(screen.poll(0.1), (30, 40))

    def test_dock_relative_mouse(self):
        trackpad = _Pogo(1696, 1200)
        tap_start(trackpad, 200, 500)
        self.assertEqual((trackpad.x, trackpad.y), (848, 600))
        trackpad.feed(3, 53, 330)
        trackpad.feed(3, 54, 490)
        trackpad.feed(0, 0, 0)
        self.assertEqual((trackpad.x, trackpad.y), (978, 590))
        trackpad.feed(1, 272, 1)
        trackpad.feed(0, 0, 0)
        trackpad.feed(1, 272, 0)
        self.assertEqual(trackpad.feed(0, 0, 0), (978, 590))
        self.assertIsNone(tap_end(trackpad))
        tap_start(trackpad, 900, 200)
        self.assertEqual((trackpad.x, trackpad.y), (978, 590))
        trackpad.feed(3, 55, 2)
        trackpad.feed(1, 272, 1)
        trackpad.feed(0, 0, 0)
        trackpad.feed(1, 272, 0)
        self.assertIsNone(trackpad.feed(0, 0, 0))


class Display(unittest.TestCase):
    def test_layout(self):
        fix, var = bytearray(80), bytearray(160)
        struct.pack_into('<I', fix, 24, 14000*2410)
        struct.pack_into('<I', fix, 48, 14000)
        struct.pack_into('<8I', var, 0, 3392, 2400, 3400, 2410, 2, 4, 32, 0)
        struct.pack_into('<9I', var, 32, 16, 8, 0, 8, 8, 0, 0, 8, 0)
        self.assertEqual(_layout(fix, var), (3392, 2400, 14000, 56008, 14000*2410, 'BGRA'))
        for offset, value in ((0, 2400), (4, 3392), (24, 16), (32, 24), (16, 40)):
            invalid = bytearray(var)
            struct.pack_into('<I', invalid, offset, value)
            self.assertRaises(ValueError, _layout, fix, invalid)
        struct.pack_into('<I', fix, 24, 16384)
        self.assertRaises(ValueError, _layout, fix, var)

    def test_pixel_order_padding_and_cursor_restore(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest('Pillow required for pixel conversion test')
        screen = Screen.__new__(Screen)
        screen.width, screen.height, screen._w, screen._h = 40, 30, 80, 60
        screen._stride, screen._offset, screen._order = 328, 12, 'BGRA'
        screen._fb = bytearray(328*60+12)
        screen._cursor = None
        image = Image.new('RGB', (40, 30), 'red')
        image.putpixel((39, 29), (0, 0, 255))
        screen.show(image)
        self.assertEqual(screen._fb[:12], bytes(12))
        self.assertEqual(screen._fb[12:16], bytes((0, 0, 255, 255)))
        self.assertEqual(screen._fb[332:340], bytes(8))
        self.assertEqual(screen._fb[-12:-8], bytes((255, 0, 0, 255)))
        original = bytes(screen._fb)
        for point in ((0, 0), (38, 28), (39, 29)):
            screen._pointer(point)
            self.assertNotEqual(screen._fb, original)
        screen._pointer(None)
        self.assertEqual(screen._fb, original)


if __name__ == '__main__':
    unittest.main()
