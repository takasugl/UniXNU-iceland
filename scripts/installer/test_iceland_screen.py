# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host tests of the Linux OPD2513 display and evdev adapters. No hardware access."""
import os
import struct
import time
import unittest
from unittest.mock import patch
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


class Hold(unittest.TestCase):
    down = [(3, 57, 1), (3, 53, 16960), (3, 54, 12000), (1, 330, 1), (0, 0, 0)]
    up = [(3, 57, -1), (1, 330, 0), (0, 0, 0)]
    press = [(1, 272, 1), (0, 0, 0)]
    release = [(1, 272, 0), (0, 0, 0)]

    def setUp(self):
        self.screen = Screen.__new__(Screen)
        self.screen._devices = {}
        self.screen._frame = None
        self.screen._next_scan = time.monotonic() + 60

    def add(self, reader):
        rd, wr = os.pipe()
        self.addCleanup(os.close, wr)
        self.addCleanup(os.close, rd)
        self.screen._devices[rd] = ('mock', reader)
        return wr

    def send(self, wr, micros, events):
        stamp = divmod(micros, 1_000_000)
        os.write(wr, b''.join(_EVENT.pack(*stamp, *event) for event in events))

    def test_two_seconds_exact_and_animation(self):
        wr = self.add(touch())
        self.send(wr, 1_333_333, self.down)
        self.assertIsNone(self.screen.poll(0))
        self.assertEqual(self.screen.held_seconds, 0)
        with patch('iceland_screen.time.monotonic_ns', return_value=3_333_333_000):
            self.assertEqual(self.screen.contact(), (848, 600, 2.0))
        self.send(wr, 3_333_333, [(3, 53, 17400), (0, 0, 0)] + self.up)
        self.assertEqual(self.screen.poll(0), (870, 600))
        self.assertEqual(self.screen.press_origin, (848, 600))
        self.assertEqual(self.screen.held_seconds, 2.0)
        self.assertAlmostEqual(self.screen.press_started, 1.333333)
        self.assertIsNone(self.screen.contact())
        self.assertRaises(AttributeError, setattr, self.screen, 'held_seconds', 300)
        self.assertIsNone(self.screen.poll(0))
        self.assertEqual(self.screen.held_seconds, 0)
        self.assertIsNone(self.screen.press_origin)

    def test_delayed_batch_uses_first_tap_time_only(self):
        wr = self.add(touch())
        self.send(wr, 123, self.down)
        self.send(wr, 2_000_122, self.up)
        self.send(wr, 3_000_000, self.down)
        self.send(wr, 7_000_000, self.up)
        self.assertEqual(self.screen.poll(0), (848, 600))
        self.assertEqual(self.screen.held_seconds, 1.999999)
        self.assertLess(self.screen.held_seconds, 2)
        self.assertIsNone(self.screen.poll(0))
        self.assertEqual(self.screen.held_seconds, 0)

    def test_cancelled_touch_must_restart(self):
        for interruption in [
            [(3, 53, 17420), (0, 0, 0), (3, 53, 16960)],
            [(3, 53, 17360), (3, 54, 12400)],
            [(3, 47, 1), (3, 57, 2), (3, 57, -1), (3, 47, 0)],
            [(3, 57, -1), (3, 57, 7)],
            [(0, 3, 0)],
        ]:
            with self.subTest(interruption=interruption):
                wr = self.add(touch())
                self.send(wr, 0, self.down)
                self.send(wr, 1_000_000, interruption + [(0, 0, 0)])
                self.assertIsNone(self.screen.poll(0))
                self.assertIsNone(self.screen.contact())
                self.send(wr, 3_000_000, self.up)
                self.assertIsNone(self.screen.poll(0))
                self.assertEqual(self.screen.held_seconds, 0)
                self.send(wr, 4_000_000, self.down)
                self.send(wr, 4_005_000, self.up)
                self.assertEqual(self.screen.poll(0), (848, 600))
                self.assertEqual(self.screen.held_seconds, 0.005)

    def test_mouse_and_dock_use_physical_button(self):
        for reader, motion in [(_Mouse(1696, 1200), [(2, 0, 23), (2, 0, -23)]),
                               (_Pogo(1696, 1200), [(3, 53, 17000), (0, 0, 0), (3, 53, 16960)])]:
            with self.subTest(reader=reader):
                wr = self.add(reader)
                if isinstance(reader, _Pogo):
                    self.send(wr, 1, self.down)
                    self.assertIsNone(self.screen.poll(0))
                    self.assertIsNone(self.screen.contact())
                self.send(wr, 5_000_000, self.press)
                self.send(wr, 7_020_000, self.release)
                self.assertEqual(self.screen.poll(0), (848, 600))
                self.assertEqual(self.screen.held_seconds, 2.02)
                self.send(wr, 8_000_000, self.press)
                self.send(wr, 9_000_000, motion + [(0, 0, 0)])
                self.send(wr, 11_000_000, self.release)
                self.assertIsNone(self.screen.poll(0))
                self.assertIsNone(self.screen.contact())
                self.assertEqual(self.screen.held_seconds, 0)

    def test_dock_lift_multitouch_palm_and_drop(self):
        for interruption in [self.up, [(3, 47, 1), (3, 57, 2)], [(3, 55, 2)], [(0, 3, 0)]]:
            with self.subTest(interruption=interruption):
                wr = self.add(_Pogo(1696, 1200))
                self.send(wr, 100, self.down + self.press)
                self.send(wr, 500, interruption + [(0, 0, 0)])
                self.send(wr, 3_000_000, self.release)
                self.assertIsNone(self.screen.poll(0))
                self.assertIsNone(self.screen.contact())
                self.assertEqual(self.screen.held_seconds, 0)

    def test_clock_regression_and_mouse_drop(self):
        for when, events in [(0, [(0, 0, 0)]), (3_000_000, [(0, 3, 0), (0, 0, 0)])]:
            wr = self.add(_Mouse(1696, 1200))
            self.send(wr, 2_000_000, self.press)
            self.send(wr, when, events)
            self.send(wr, 5_000_000, self.release)
            self.assertIsNone(self.screen.poll(0))
            self.assertEqual(self.screen.held_seconds, 0)

    def test_overlapping_devices(self):
        touch_fd = self.add(touch())
        mouse_fd = self.add(_Mouse(1696, 1200))
        self.send(touch_fd, 1, self.down)
        self.send(mouse_fd, 1_000_000, self.press)
        self.assertIsNone(self.screen.poll(0))
        self.assertIsNone(self.screen.contact())
        self.send(touch_fd, 5_000_000, self.up)
        self.send(mouse_fd, 6_000_000, self.release)
        self.assertIsNone(self.screen.poll(0))
        self.assertEqual(self.screen.held_seconds, 0)
        self.send(touch_fd, 7_000_000, self.down)
        self.send(mouse_fd, 8_000_000, self.press)
        self.send(touch_fd, 10_000_000, self.up)
        self.send(mouse_fd, 11_000_000, self.release)
        self.assertIsNone(self.screen.poll(0))
        self.assertEqual(self.screen.held_seconds, 0)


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
