# SPDX-License-Identifier: BSD-2-Clause-Patent
import struct
import unittest
import zlib

from trial_log import SIZE
from trial_report import summarize


def fixture(events, reason=6, text=b''):
    lines = [b'[trial] ms=%d event=%d GiB=0 command_ms=%d copy_ms=%d' % e for e in events]
    data = b'\n'.join([text, *lines, b''])
    seq = len(events)
    h = struct.pack('>8s16sIIQI', b'ICETR021', b'a'*16, seq, reason, 2, len(data))
    block = (h + data).ljust(SIZE-4, b'\0')
    block += struct.pack('>I', zlib.crc32(block))
    return block + bytes(SIZE) if seq % 2 else bytes(SIZE) + block


class Report(unittest.TestCase):
    steps = [(0, 1, 0, 0), (5, 11, 1, 2), (25, 12, 1, 2), (35, 6, 3, 4)]

    def test_intervals_and_redaction(self):
        data = fixture(self.steps, text=b'private text\nEARLY_PANIC RAM Data setup failed: 45 stage=2 @file')
        r = summarize(data, b'a'*16)
        self.assertEqual(r['intervals'][1], ('root discovery', 'root mount', 20, 0, 0))
        self.assertEqual(r['intervals'][2][-3:], (10, 2, 2))
        self.assertEqual(r['data_error'], (45, 2))
        self.assertNotIn('private', repr(r))

    def test_partial_record(self):
        r = summarize(fixture(self.steps[1:]), b'a'*16)
        self.assertFalse(r['starts_at_storage'])
        self.assertIsNone(r['data_error'])

    def test_no_desktop_inference(self):
        r = summarize(fixture([(0, 1, 0, 0), (20, 15, 3, 4)], 15), b'a'*16)
        self.assertFalse(r['desktop_confirmed'])

    def test_numeric_post_observations(self):
        text = (b'private text\n[Iceland] post=5 phase=2 errno=0 images=1 mask=1\r\n'
                b'[Iceland] post=30 phase=4 errno=0 images=97 mask=63\n')
        steps = [(5500, 46, 3, 1), (30500, 47, 8, 2), (100500, 4, 10, 3)]
        r = summarize(fixture(steps, 4, text), b'a'*16)
        self.assertEqual(r['post'], [(5, 2, 0, 1, 1), (30, 4, 0, 97, 63)])
        self.assertFalse(r['desktop_confirmed'])
        self.assertNotIn('private', repr(r))
        # Each visible line needs a subsequent matching timestamp. Busy
        # controller events can be dropped without erasing earlier rows.
        r = summarize(fixture(steps[1:], 4, text), b'a'*16)
        self.assertEqual(r['post'], [(30, 4, 0, 97, 63)])
        for bad in (text.replace(b'mask=63', b'mask=64'),
                    text.replace(b'phase=2', b'phase=8'), text + text):
            with self.assertRaises(ValueError):
                summarize(fixture(steps, 4, bad), b'a'*16)

    def test_invalid(self):
        for block in [fixture(self.steps, 5), fixture([(10, 6, 6, 7)]),
                      fixture([(20, 1, 1, 1), (10, 6, 1, 1)]),
                      fixture([(10, 1, 5, 0), (20, 6, 3, 1)]),
                      fixture([(10, 99, 0, 1), (15, 6, 1, 2)]),
                      fixture([(10, 6, 0, 1)], text=b'[trial] ms=broken')]:
            with self.assertRaises(ValueError):
                summarize(block, b'a'*16)
        with self.assertRaises(ValueError):
            summarize(fixture(self.steps), b'b'*16)


if __name__ == '__main__':
    unittest.main()
