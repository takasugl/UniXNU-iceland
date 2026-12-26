# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 Linux framebuffer and evdev, with no display server.

The OPD2513 DT already swaps and inverts the Novatek axes. Use the reported
ABS ranges, never raw controller coordinates or fixed event device numbers.
"""
import fcntl
import mmap
import os
from pathlib import Path
import select
import struct
import time


# Linux aarch64 UAPI, little endian. struct input_event has two 64-bit time fields.
_EVENT = struct.Struct('<qqHHi')
_SYN, _KEY, _REL, _ABS = range(4)
_SLOT, _X, _Y, _ID = 47, 53, 54, 57
_LEFT, _TOUCH = 0x110, 0x14a
_REPORT, _DROPPED = 0, 3


def _layout(fix, var):
    width, height, vx, vy, x, y, bpp, gray = struct.unpack_from('<8I', var)
    length, kind = struct.unpack_from('<2I', fix, 24)
    stride = struct.unpack_from('<I', fix, 48)[0]
    rgb = struct.unpack_from('<9I', var, 32)
    formats = {(16, 8, 0, 8, 8, 0, 0, 8, 0): 'BGRA',
               (0, 8, 0, 8, 8, 0, 16, 8, 0): 'RGBA'}
    if (width != 3392 or height != 2400 or kind or gray or bpp != 32 or rgb not in formats or
            x + width > vx or y + height > vy or stride < vx * 4 or
            (y + height - 1) * stride + (x + width) * 4 > length or length > 256 << 20):
        raise ValueError('unsupported OPD2513 framebuffer')
    return width, height, stride, y * stride + x * 4, length, formats[rgb]


def _get(fd, code, size):
    data = bytearray(size)
    fcntl.ioctl(fd, code, data, True)
    return data


def _evdev(fd, code, size):
    return _get(fd, 0x80004500 | size << 16 | code, size)


def _range(fd, code):
    _, low, high, _, _, _ = struct.unpack('<6i', _evdev(fd, 0x40 + code, 24))
    if high <= low:
        raise ValueError('invalid evdev axis')
    return low, high


def _scale(value, limits, extent):
    low, high = limits
    return max(0, min(extent - 1, (value - low) * extent // (high - low + 1)))


class _Touch:
    """Linux type-B events. Issue one tap on release, never on contact."""
    def __init__(self, width, height, limits):
        self.size = width, height
        self.limits = limits
        self.slot = 0
        self.axes = {}
        self.active = set()
        self.point = self.start = None
        self.cancelled = False
        self.dropped = False

    def feed(self, kind, code, value):
        if kind == _SYN and code == _DROPPED:
            self.active.clear()
            self.axes.clear()
            self.point = self.start = None
            self.dropped = True
        if self.dropped:
            if kind == _KEY and code == _TOUCH and value == 0:
                self.dropped = False
                self.cancelled = True
            return
        if kind == _ABS and code == _SLOT:
            self.slot = value
        elif kind == _ABS and code == _ID:
            if value < 0:
                self.active.discard(self.slot)
            else:
                if self.active or self.start is not None:
                    self.cancelled = True
                self.active.add(self.slot)
        elif kind == _ABS and code in (_X, _Y):
            axis = int(code == _Y)
            self.axes.setdefault(self.slot, [None, None])[axis] = _scale(
                value, self.limits[axis], self.size[axis])
        elif kind == _SYN and code == _REPORT:
            if not self.active:
                tap = None if self.cancelled else self.point
                self.point = self.start = None
                self.cancelled = False
                return tap
            if len(self.active) != 1 or self.cancelled:
                return
            xy = self.axes.get(next(iter(self.active)))
            if xy and None not in xy:
                self.point = tuple(xy)
                if self.start is None:
                    self.start = self.point
                if max(abs(a-b) for a, b in zip(self.start, xy)) > 22:
                    self.cancelled = True


class _Mouse:
    """Relative pointer devices. Commit physical left clicks on release."""
    def __init__(self, width, height):
        self.width, self.height = width, height
        self.x, self.y = width // 2, height // 2
        self.press = None
        self.dropped = False

    def feed(self, kind, code, value):
        if kind == _SYN and code == _DROPPED:
            self.dropped, self.press = True, None
        elif self.dropped:
            if kind == _SYN and code == _REPORT:
                self.dropped = False
        elif kind == _REL and code == 0:
            self.x = min(self.width-1, max(0, self.x + value))
        elif kind == _REL and code == 1:
            self.y = min(self.height-1, max(0, self.y + value))
        elif kind == _KEY and code == _LEFT:
            if value == 1:
                self.press = self.x, self.y
            elif value == 0:
                old, self.press = self.press, None
                if old and abs(old[0]-self.x) + abs(old[1]-self.y) < 15:
                    return self.x, self.y


class _Pogo(_Mouse):
    """Convert one dock contact into relative movement, never absolute taps.

    The keyboard's button reports physical clicks via BTN_LEFT. Ignore a
    second finger or palm and reset the origin when a new contact starts.
    """
    def __init__(self, width, height):
        super().__init__(width, height)
        self.slot = 0
        self.axes = {}
        self.active = set()
        self.origin = None
        self.click = None

    def feed(self, kind, code, value):
        if kind == _SYN and code == _DROPPED:
            self.active.clear()
            self.axes.clear()
            self.origin = self.click = None
            return super().feed(kind, code, value)
        if self.dropped:
            return super().feed(kind, code, value)
        if kind == _ABS and code == _SLOT:
            self.slot = value
        elif kind == _ABS and code == _ID:
            self.origin = None
            if value < 0:
                self.active.discard(self.slot)
            else:
                self.active.add(self.slot)
        elif kind == _ABS and code in (_X, _Y, 55):
            self.axes.setdefault(self.slot, [None, None, 0])[code-_X] = value
        elif kind == _KEY and code == _LEFT:
            self.click = value
        elif kind == _SYN and code == _REPORT:
            xy = self.axes.get(next(iter(self.active))) if len(self.active) == 1 else None
            if len(self.active) > 1 or (xy and xy[2]):
                self.press = self.origin = self.click = None
                return
            if xy and None not in xy:
                if self.origin:
                    for axis in (0, 1):
                        super().feed(_REL, axis, xy[axis] - self.origin[axis])
                self.origin = tuple(xy)
            if self.click is not None:
                button, self.click = self.click, None
                if button == 0 or self.active:
                    return super().feed(_KEY, _LEFT, button)


class Screen:
    """The UI works in logical landscape pixels. Hardware is opened only on construction."""
    def __init__(self, width=1696, height=1200):
        self.width, self.height = width, height
        self._devices = {}
        self._next_scan = 0
        self._frame = self._cursor = None
        fd = os.open('/dev/fb0', os.O_RDWR | os.O_CLOEXEC)
        try:
            self._w, self._h, self._stride, self._offset, length, self._order = _layout(
                _get(fd, 0x4602, 80), _get(fd, 0x4600, 160))
            self._fb = mmap.mmap(fd, length, flags=mmap.MAP_SHARED, prot=mmap.PROT_WRITE)
        finally:
            os.close(fd)
        self._discover()

    def close(self):
        for fd in self._devices:
            os.close(fd)
        self._devices.clear()
        self._fb.close()

    def _discover(self):
        self._next_scan = time.monotonic() + 1
        known = {path for path, _ in self._devices.values()}
        for path in Path('/dev/input').glob('event*'):
            if path in known:
                continue
            fd = None
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                name = _evdev(fd, 0x06, 128).split(b'\0')[0]
                if name == b'NVTCapacitiveTouchScreen':
                    reader = _Touch(self.width, self.height, (_range(fd, _X), _range(fd, _Y)))
                elif (name.endswith(b' Touchpad') and
                      struct.unpack('<4H', _evdev(fd, 2, 8))[1:3] == (0x22d9, 0x3869)):
                    reader = _Pogo(self.width, self.height)
                else:
                    events = _evdev(fd, 0x20, 8)
                    if not events[0] & (1 << _REL) or _evdev(fd, 0x20 + _REL, 8)[0] & 3 != 3:
                        continue
                    keys = _evdev(fd, 0x20 + _KEY, 96)
                    if not keys[_LEFT // 8] & (1 << (_LEFT % 8)):
                        continue
                    reader = _Mouse(self.width, self.height)
                self._devices[fd] = path, reader
                fd = None
            except (OSError, ValueError):
                pass
            finally:
                if fd is not None:
                    os.close(fd)

    def _paint(self, x, y, width, height, data, source_stride=None, source_start=0):
        count = width * 4
        src = source_stride or count
        dst = self._offset + y * self._stride + x * 4
        view = memoryview(data)
        if src == count == self._stride:
            self._fb[dst:dst + count * height] = view[source_start:source_start + count * height]
            return
        for row in range(height):
            i, j = dst + row * self._stride, source_start + row * src
            self._fb[i:i+count] = view[j:j+count]

    def _pointer(self, point):
        if self._frame is None or point == self._cursor:
            return
        for old, pos in ((True, self._cursor), (False, point)):
            if pos is None:
                continue
            x, y = pos[0] * self._w // self.width, pos[1] * self._h // self.height
            w, h = min(32, self._w-x), min(43, self._h-y)
            if old:
                self._paint(x, y, w, h, self._frame, self._w * 4, (y*self._w+x)*4)
            else:
                from PIL import Image, ImageDraw
                patch = Image.frombytes('RGBA', (w, h), b''.join(
                    self._frame[i:i+w*4] for i in ((n*self._w+x)*4 for n in range(y, y+h))),
                    'raw', self._order)
                ImageDraw.Draw(patch).polygon([(0, 0), (0, 40), (10, 30), (17, 42),
                                               (24, 38), (17, 26), (31, 25)],
                                              fill='white', outline='black', width=2)
                self._paint(x, y, w, h, patch.tobytes('raw', self._order))
        self._cursor = point

    def show(self, image):
        from PIL import Image
        if image.size != (self.width, self.height):
            raise ValueError('unexpected logical frame dimensions')
        frame = image.convert('RGB').resize((self._w, self._h), Image.Resampling.NEAREST)
        self._frame = frame.convert('RGBA').tobytes('raw', self._order)
        self._paint(0, 0, self._w, self._h, self._frame)
        old, self._cursor = self._cursor, None
        self._pointer(old)

    def poll(self, timeout):
        until = time.monotonic() + max(0, timeout)
        while True:
            if time.monotonic() >= self._next_scan:
                self._discover()
            ready = select.select(list(self._devices), [], [],
                                  max(0, min(until, self._next_scan) - time.monotonic()))[0]
            tap = None
            for fd in ready:
                _, reader = self._devices[fd]
                try:
                    data = os.read(fd, _EVENT.size * 128)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b''
                if not data or len(data) % _EVENT.size:
                    os.close(fd)
                    del self._devices[fd]
                    continue
                for _, _, kind, code, value in _EVENT.iter_unpack(data):
                    result = reader.feed(kind, code, value)
                    if result is not None and tap is None:
                        tap = result
                self._pointer((reader.x, reader.y) if isinstance(reader, _Mouse) else None)
            if tap is not None or time.monotonic() >= until:
                return tap
