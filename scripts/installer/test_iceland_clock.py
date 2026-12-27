# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Only synthetic SNTP responses. No DNS, real sockets or clock changes."""
import runpy
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import iceland_clock as clock


def stamp(unix):
    return (int((unix + 2208988800) * 2**32) % 2**64).to_bytes(8, "big")


class ClockTests(unittest.TestCase):
    def setUp(self):
        self.ips = dict(zip(clock._SERVERS, ["1.1.1.1", "8.8.8.8", "9.9.9.9"], strict=True))
        self.replies = dict.fromkeys(self.ips.values(), 1800000000.5)
        self.sent = []
        self.change = lambda packet: None
        test = self

        class Peer:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

            def settimeout(self, timeout):
                test.assertTrue(0 < timeout <= 4)

            def connect(self, address):
                self.ip, port = address
                test.assertEqual(port, 123)

            def send(self, request):
                self.request = request
                test.sent.append(request)
                return len(request)

            def recv(self, size):
                unix = test.replies[self.ip]
                if unix is None:
                    raise TimeoutError
                packet = bytearray(48)
                packet[:2] = bytes((0x24, 2))
                packet[24:32] = self.request[40:48]
                packet[32:48] = stamp(unix) * 2
                test.change(packet)
                return bytes(packet[:size])

        self.dns = self.enterContext(patch.object(clock.socket, "gethostbyname", side_effect=self.ips.get))
        self.udp = self.enterContext(patch.object(clock.socket, "socket", side_effect=lambda *a: Peer()))
        self.setter = self.enterContext(patch.object(clock.time, "clock_settime"))

        def worker(**kwargs):
            thread = threading.Thread(**kwargs)
            # Join any late responders before removing the network mocks.
            self.addCleanup(thread.join)
            return thread

        fake = SimpleNamespace(Thread=worker, Event=threading.Event)
        self.enterContext(patch.object(clock, "threading", fake))

    def test_import_is_idle(self):
        runpy.run_path(clock.__file__)
        self.dns.assert_not_called()
        self.udp.assert_not_called()
        self.setter.assert_not_called()

    def test_epochs_and_random_echo(self):
        with patch.object(clock.time, "time", return_value=0):
            for unix in (1800000000.5, 2085978495.25, 2085978496.5, 4000000000.75):
                self.replies = dict.fromkeys(self.replies, unix)
                self.assertAlmostEqual(clock.network_time(), unix, delta=0.5)
        self.setter.assert_not_called()
        packets = self.sent.copy()
        self.assertTrue(all(q[:40] == b"\x23" + bytes(39) for q in packets))
        self.assertEqual(len({q[40:] for q in packets if len(q) == 48 and any(q[40:])}), len(packets))

    def test_two_distinct_responders_required(self):
        self.replies = dict(zip(self.replies, (1800000000, 1800000010, None), strict=True))
        self.assertIsNone(clock.network_time())
        self.replies["9.9.9.9"] = 1800000001
        self.assertAlmostEqual(clock.network_time(), 1800000000.5, delta=0.5)
        self.dns.side_effect = lambda host: "1.1.1.1"
        self.assertIsNone(clock.network_time())

    def test_local_and_multicast_destinations_rejected(self):
        self.dns.side_effect = dict(zip(self.ips, ("10.1.1.1", "127.0.0.1", "224.0.0.1"), strict=True)).get
        self.replies = dict.fromkeys(("10.1.1.1", "127.0.0.1", "224.0.0.1"), 1800000000)
        self.assertIsNone(clock.network_time())
        self.udp.assert_not_called()

    def test_malformed_or_stale_packets(self):
        for start, end, replace in (
            (0, 1, b"\xe4"), (0, 1, b"\x23"), (0, 1, b"\x14"),
            (1, 2, b"\0"), (1, 2, b"\x10"), (24, 32, b"stale!!!"),
            (32, 40, bytes(8)), (40, 48, bytes(8)),
            (32, 40, stamp(1800000001)), (32, 40, stamp(1799999991)),
            (47, 48, b""), (48, 48, b"x"),
        ):
            with self.subTest(start=start, replace=replace):
                self.change = lambda p, where=slice(start, end), data=replace: p.__setitem__(where, data)
                self.assertIsNone(clock.network_time())

    def test_range_and_failures(self):
        for bad in (1, 1767225599.5, 4102444800):
            self.replies = dict.fromkeys(self.replies, bad)
            self.assertIsNone(clock.network_time())
        self.dns.side_effect = OSError("DNS unavailable")
        self.assertIsNone(clock.network_time())
        self.setter.assert_not_called()

    def test_stuck_dns_obeys_shared_deadline(self):
        gate = threading.Event()
        self.dns.side_effect = lambda host: gate.wait(2) and self.ips[host]
        try:
            with patch.object(clock, "_BUDGET", 0.05):
                start = time.monotonic()
                self.assertIsNone(clock.network_time())
                self.assertLess(time.monotonic() - start, 0.8)
        finally:
            gate.set()
        self.udp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
