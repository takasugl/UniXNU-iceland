# SPDX-License-Identifier: BSD-2-Clause-Patent
"""OPD2513 Linux framebuffer and evdev, with no display server.

The OPD2513 DT already swaps and inverts the Novatek axes. Use the reported
ABS ranges, never raw controller coordinates or fixed event device numbers.
"""
import fcntl
from heapq import merge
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


class _Press:
    """One uninterrupted press. Authorize on release using evdev time only."""
    def __init__(self):
        self.start = self.point = None
        self.down_us = self.last_us = None
        self.dropped = False

    def discard(self):
        self.start = self.point = None
        self.down_us = None

    def begin(self, point):
        self.start = self.point = point
        self.down_us = self.last_us

    def move(self, point):
        if self.start is not None:
            dx, dy = point[0] - self.start[0], point[1] - self.start[1]
            if dx*dx + dy*dy > 22*22:
                self.discard()
            else:
                self.point = point

    def release(self):
        point = self.point
        self.discard()
        return point

    def event(self, sec, usec, kind, code, value):
        now = sec * 1_000_000 + usec
        if sec < 0 or not 0 <= usec < 1_000_000 or (self.last_us is not None and now < self.last_us):
            self.feed(_SYN, _DROPPED, 0)
            self.last_us = None
            return
        self.last_us = now
        start, down = self.start, self.down_us
        tap = self.feed(kind, code, value)
        if tap is not None and start is not None and down is not None:
            return tap, start, (now - down) / 1_000_000


class _Touch(_Press):
    """Linux type-B events. Issue one tap on release, never on contact."""
    def __init__(self, width, height, limits):
        super().__init__()
        self.size = width, height
        self.limits = limits
        self.slot = 0
        self.axes = {}
        self.active = set()
        self.cancelled = False

    def discard(self):
        super().discard()
        self.cancelled = True

    def feed(self, kind, code, value):
        if kind == _SYN and code == _DROPPED:
            self.active.clear()
            self.axes.clear()
            self.discard()
            self.dropped = True
        if self.dropped:
            if kind == _KEY and code == _TOUCH and value == 0:
                self.dropped = False
                self.discard()
            return
        if kind == _ABS and code == _SLOT:
            self.slot = value
        elif kind == _ABS and code == _ID:
            if value < 0:
                self.active.discard(self.slot)
            else:
                if self.active or self.start is not None:
                    self.discard()
                self.active.add(self.slot)
        elif kind == _ABS and code in (_X, _Y):
            axis = int(code == _Y)
            self.axes.setdefault(self.slot, [None, None])[axis] = _scale(
                value, self.limits[axis], self.size[axis])
            if self.start is not None and self.slot in self.active:
                self.move(tuple(self.axes[self.slot]))
        elif kind == _SYN and code == _REPORT:
            if not self.active:
                tap = self.release()
                self.cancelled = False
                return tap
            if len(self.active) != 1 or self.cancelled:
                return
            xy = self.axes.get(next(iter(self.active)))
            if xy and None not in xy and self.start is None:
                self.begin(tuple(xy))


class _Mouse(_Press):
    """Relative pointer devices. Commit physical left clicks on release."""
    def __init__(self, width, height):
        super().__init__()
        self.width, self.height = width, height
        self.x, self.y = width // 2, height // 2

    def feed(self, kind, code, value):
        if kind == _SYN and code == _DROPPED:
            self.discard()
            self.dropped = True
        elif self.dropped:
            if kind == _SYN and code == _REPORT:
                self.dropped = False
        elif kind == _REL and code in (0, 1):
            if code == 0:
                self.x = min(self.width-1, max(0, self.x + value))
            else:
                self.y = min(self.height-1, max(0, self.y + value))
            self.move((self.x, self.y))
        elif kind == _KEY and code == _LEFT:
            if value == 1 and self.start is None:
                self.begin((self.x, self.y))
            elif value == 0:
                return self.release()
            elif value == 1:
                self.discard()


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
                if self.active or self.start is not None:
                    self.discard()
                self.active.add(self.slot)
        elif kind == _ABS and code in (_X, _Y, 55):
            self.axes.setdefault(self.slot, [None, None, 0])[code-_X] = value
            if code == 55 and value and self.slot in self.active:
                self.discard()
        elif kind == _KEY and code == _LEFT:
            self.click = value
        elif kind == _SYN and code == _REPORT:
            xy = self.axes.get(next(iter(self.active))) if len(self.active) == 1 else None
            if len(self.active) > 1 or (xy and xy[2]) or (not self.active and self.click != 0):
                self.discard()
                self.origin = self.click = None
                return
            if xy and None not in xy:
                if self.origin:
                    for axis in (0, 1):
                        super().feed(_REL, axis, xy[axis] - self.origin[axis])
                self.origin = tuple(xy)
            if self.click is not None:
                button, self.click = self.click, None
                if button == 0 or (xy and None not in xy):
                    return super().feed(_KEY, _LEFT, button)


def _events(reader, data):
    for event in _EVENT.iter_unpack(data):
        yield reader, event


class Screen:
    """The UI works in logical landscape pixels. Hardware is opened only on construction."""
    def __init__(self, width=1696, height=1200):
        self.width, self.height = width, height
        self._devices = {}
        self._held, self._press_origin = 0.0, None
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
                # EVIOCSCLOCKID on Linux arm64. A clock adjustment during
                # network setup must never turn a short click into a hold.
                fcntl.ioctl(fd, 0x400445a0, struct.pack('<i', time.CLOCK_MONOTONIC))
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

    @property
    def held_seconds(self):
        """Duration of the tap returned by the latest poll, zero on timeout."""
        return self._held

    @property
    def press_origin(self):
        """Logical press location of the returned tap, or of a live contact."""
        if self._press_origin is not None:
            return self._press_origin
        reader = self._contact_reader()
        return reader.start if reader is not None else None

    def _contact_reader(self):
        active = [r for _, r in self._devices.values() if r.down_us is not None]
        return active[0] if len(active) == 1 else None

    def contact(self):
        """Live (x, y, seconds) for animation only. Never authorize on this."""
        reader = self._contact_reader()
        if reader is not None:
            elapsed = max(0, time.monotonic_ns() // 1000 - reader.down_us)
            return (*reader.point, elapsed / 1_000_000)

    def poll(self, timeout):
        self._held, self._press_origin = 0.0, None
        self.press_started = 0.0
        until = time.monotonic() + max(0, timeout)
        while True:
            if time.monotonic() >= self._next_scan:
                self._discover()
            ready = select.select(list(self._devices), [], [],
                                  max(0, min(until, self._next_scan) - time.monotonic()))[0]
            tap = None
            streams = []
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
                streams.append(_events(reader, data))
            # A slow frame may queue both releases before we read either
            # device. Merge by event time without sorting within a device
            # (a malformed backwards timestamp must still cancel a hold).
            pointer = None
            for reader, event in merge(*streams, key=lambda pair: pair[1][:2]):
                result = reader.event(*event)
                if reader.start is not None:
                    for _, other in self._devices.values():
                        if other is not reader and other.start is not None:
                            other.discard()
                            reader.discard()
                if result is not None and tap is None:
                    tap, self._press_origin, self._held = result
                    self.press_started = (event[0] * 1_000_000 + event[1]) / 1_000_000 - self._held
                pointer = (reader.x, reader.y) if isinstance(reader, _Mouse) else None
            if streams:
                self._pointer(pointer)
            if tap is not None or time.monotonic() >= until:
                return tap
