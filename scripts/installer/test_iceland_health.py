# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline tests using generated pages, a throwaway signing key, and fake sysfs."""
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import iceland_center as center
import iceland_health as health
import iceland_wifi as wifi

PAGE = 4096
PAGES = 131072
SECRET = 'private-label-that-must-not-leak'


class Reader:
    """Only read() exists. Reject duplicate, unaligned or out-of-range reads."""
    def __init__(self, pages=None, public_key=None):
        self.pages = pages or {}
        self.public_key = public_key
        self.next = 0
        self.blank = bytes(4 << 20)

    def read(self, offset, size):
        if not (offset == self.next and size == len(self.blank) and offset + size <= PAGE * PAGES):
            raise AssertionError('unexpected read')
        self.next += size
        buf = None
        for idx, contents in self.pages.items():
            pos = idx * PAGE - offset
            if 0 <= pos < size:
                if buf is None:
                    buf = bytearray(self.blank)
                buf[pos:pos + len(contents)] = contents
        return self.blank if buf is None else bytes(buf)


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for guard in (patch.object(wifi, '_SYS', self.root),
                      patch.object(wifi, '_run', side_effect=AssertionError('unexpected command')),
                      patch.object(wifi, '_spawn', side_effect=AssertionError('unexpected service')),
                      patch.object(center.probe, '_devices', side_effect=AssertionError('unexpected device'))):
            guard.start()
            self.addCleanup(guard.stop)

    def safe(self, report):
        data = json.dumps(report, ensure_ascii=True)
        self.assertLess(len(data), 2048)
        self.assertNotIn(SECRET, data)
        self.assertNotIn('/', data)
        self.assertNotRegex(data, r'[a-fA-F0-9]{32}|192\.0\.2\.')
        self.assertEqual(json.loads(data), report)

    def inspect(self, reader):
        report = health.storage(reader)
        self.assertEqual(reader.next, PAGE * PAGES)
        self.assertEqual(set(report), {'region_bytes', 'page_bytes', 'nonzero_pages', 'first_page',
                                      'last_page', 'ranges', 'ranges_truncated', 'head', 'selector1',
                                      'selector2', 'ticket', 'proof_valid'})
        self.safe(report)
        return report

    def test_empty(self):
        report = self.inspect(Reader())
        self.assertEqual(report, dict(region_bytes=PAGE * PAGES, page_bytes=PAGE, nonzero_pages=0,
                                      first_page=None, last_page=None, ranges=[], ranges_truncated=False,
                                      head='ZERO', selector1='ZERO', selector2='ZERO', ticket='ZERO',
                                      proof_valid=False))

    def test_known_prefixes_unknown_private_page_and_chunk_boundary(self):
        secret = SECRET.encode()
        pages = {0: b'ICEMNT02' + secret, 1: b'ICESEL02' + secret, 2: b'SHNGDATA', 3: b'SHNGROOT',
                 1023: secret, 1024: secret, PAGES - 1: bytes(PAGE - 1) + b'x'}
        report = self.inspect(Reader(pages))
        self.assertEqual([report[k] for k in ('head', 'selector1', 'selector2', 'ticket')],
                         ['ICEMNT02', 'ICESEL02', 'SHNGDATA', 'SHNGROOT'])
        self.assertFalse(report['proof_valid'])
        self.assertEqual(report['ranges'], [[0, 3], [1023, 1024], [PAGES - 1, PAGES - 1]])
        self.assertEqual(report['nonzero_pages'], 7)
        pages[0] = secret
        self.assertEqual(self.inspect(Reader(pages))['head'], 'UNKNOWN')

    def test_fragmented_ranges_stay_bounded_and_counts_are_exact(self):
        reader = Reader()
        reader.blank = (bytes(PAGE) + b'x' * PAGE) * 512
        report = self.inspect(reader)
        self.assertEqual(report['nonzero_pages'], PAGES // 2)
        self.assertEqual((report['first_page'], report['last_page']), (1, PAGES - 1))
        self.assertEqual(report['ranges'], [[n, n] for n in range(1, 16, 2)])
        self.assertTrue(report['ranges_truncated'])

    def test_all_nonzero_pages_form_one_range(self):
        reader = Reader()
        reader.blank = b'\xff' * len(reader.blank)
        report = self.inspect(reader)
        self.assertEqual(report['ranges'], [[0, PAGES - 1]])
        self.assertEqual(report['nonzero_pages'], PAGES)
        self.assertFalse(report['ranges_truncated'])
        self.assertFalse(report['proof_valid'])

    def test_no_partial_or_sensitive_error_report(self):
        for failure in (OSError('/private/' + SECRET), ValueError(SECRET)):
            with patch.object(Reader, 'read', side_effect=[bytes(4 << 20), failure]):
                with self.assertRaisesRegex(ValueError, '^maintenance read failed$'):
                    health.storage(Reader())
        with patch.object(Reader, 'read', return_value=bytes(100)):
            with self.assertRaisesRegex(ValueError, '^incomplete maintenance read$'):
                health.storage(Reader())

    def test_signed_proof_does_not_imply_ownership(self):
        key = self.root / 'throwaway.key'
        pub = self.root / (SECRET + '.pub')
        data = self.root / 'manifest'
        openssl = center.updates._openssl
        openssl('genpkey', '-algorithm', 'ED25519', '-out', key)
        openssl('pkey', '-in', key, '-pubout', '-out', pub)
        raw = json.dumps(dict(schema='ICEMNT02', model='OPD2513', base=center.SOURCE, size=PAGE,
                              kit='fa' * 32, loader='ba' * 32, installed='ab' * 32)).encode()
        data.write_bytes(raw)
        sig = openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', data)
        header = struct.pack('<I', len(raw))
        good = center.pack(header + sig + raw)
        for page, valid in ((good, True), (center.pack(header + bytes(64) + raw), False),
                            (good[:-1] + bytes([good[-1] ^ 1]), False)):
            report = self.inspect(Reader({center.PROOF // PAGE: page}, pub))
            self.assertEqual(report['head'], 'ZERO')
            self.assertEqual(report['proof_valid'], valid)
            self.assertEqual(report['first_page'], center.PROOF // PAGE)

    def test_wireless_is_passive_and_discards_names(self):
        net = self.root / 'class/net'
        net.mkdir(parents=True)
        (self.root / 'module/qrtr').mkdir(parents=True)
        (self.root / 'module' / SECRET).mkdir()
        report = health.wireless()
        self.safe(report)
        self.assertEqual(set(report), {'code', 'interface_found', 'modules'})
        self.assertEqual(report['code'], 'W01')
        self.assertTrue(report['modules']['qrtr'])
        self.assertFalse(report['modules']['qrtr_mhi'])
        self.assertFalse(report['interface_found'])
        for status, expected in (('W05 ' + SECRET, 'W05'), ('W06x', 'W07'), (SECRET, 'W07')):
            with patch.object(wifi, '_not_ready', return_value=status):
                report = health.wireless()
                self.safe(report)
                self.assertEqual(report['code'], expected)
        (net / 'wlprivate/phy80211').mkdir(parents=True)
        report = health.wireless()
        self.assertEqual(report['code'], 'W00')
        self.assertTrue(report['interface_found'])
        self.assertNotIn('wlprivate', json.dumps(report))
        self.safe(report)
        (net / 'wlan1/phy80211').mkdir(parents=True)
        self.assertEqual(health.wireless()['code'], 'W07')


if __name__ == '__main__':
    unittest.main()
