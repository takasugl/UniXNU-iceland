# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Local socketpair integration tests. No hardware, wireless or real listeners."""

import contextlib
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

import iceland_diag as diag

sys.path.insert(0, str(Path(__file__).resolve().parent / "linux"))
import usb_client as client

PRIVATE = "do-not-disclose"
TARGET = {
    "model": "OPD2513",
    "mode": "live",
    "slot": "b",
    "boot_environment": "uboot-ram",
    "owned": False,
    "occupied": True,
}
WIFI = {"stage": "W07", "modules": {"ath12k": True}}


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        stack = self.guard = contextlib.ExitStack()
        self.addCleanup(stack.close)
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.key = folder / "host.pem"
        self.pub = folder / "host.pub"
        diag.updates._openssl("genpkey", "-algorithm", "ED25519", "-out", self.key)
        self.key.chmod(0o600)
        diag.updates._openssl("pkey", "-in", self.key, "-pubout", "-out", self.pub)
        self.marker = folder / "operator"
        stack.enter_context(patch.object(diag, "PUBLIC", self.pub))
        stack.enter_context(patch.object(diag, "OPERATOR", self.marker))
        self.app = SimpleNamespace(
            preview=False,
            operator=False,
            store=Mock(armed=False),
            checked=False,
            ram_backup=True,
            confirm=None,
            ssid="",
            clock_input=None,
            page=0,
            recheck=threading.Event(),
            busy=None,
            message=PRIVATE,
            secret=PRIVATE,
            ip="192.0.2.99",
            model=dict(TARGET, boot_session=PRIVATE),
            rows=[(PRIVATE, state, PRIVATE) for state in ("ok", "run", "wait", PRIVATE, "bad")],
        )
        self.storage = Mock(armed=False, public_key=self.pub)
        self.storage.inspect.return_value = dict(TARGET, boot_session=PRIVATE)
        self.make_store = self.stub(diag.center, "Store", self.storage)
        self.power = self.stub(diag.center, "battery_percent", 73)
        self.wireless = self.stub(diag.health, "wireless", WIFI)
        self.status = self.stub(diag.wifi, "status", self.app.ip)
        self.link = self.stub(diag.wifi, "connected_band", "5 GHz")
        self.scan = self.stub(
            diag.wifi,
            "scan",
            [
                {"ssid": PRIVATE, "security": diag.wifi.WPA2, "signal": -43, "freqs": (5180, 5745)},
                {"ssid": PRIVATE, "security": "Open", "signal": -64, "freqs": (2437,)},
            ],
        )
        self.provision = self.stub(diag.center, "provision_files", (PRIVATE, b"", b""))
        self.verify = self.stub(diag.updates, "verify", {"version": 37, "path": PRIVATE})
        self.setup_link = self.stub(diag.ncm, "setup", "iceusb7")
        self.identity = self.stub(diag.center.probe, "_identity", TARGET)
        # Simulate a root server without spoofing the client key owner's uid.
        self.uid = Mock(return_value=0)
        stack.enter_context(patch.object(diag, "os", SimpleNamespace(geteuid=self.uid)))
        self.forbidden = []
        for obj, name in (
            (diag.center.probe, "_live"),
            (diag.wifi, "_interface"),
            (diag.wifi, "connect"),
            (diag.updates, "stage"),
            (diag.updates, "check"),
            (diag.updates.urllib.request, "build_opener"),
            (diag.ncm, "_setup"),
            (os, "pwrite"),
        ):
            blocked = self.stub(obj, name, None)
            blocked.side_effect = AssertionError("unexpected I/O")
            self.forbidden.append(blocked)
        self.addCleanup(self.no_writes)

    def stub(self, target, name, result):
        return self.guard.enter_context(patch.object(target, name, return_value=result))

    def no_writes(self):
        for fn in self.forbidden:
            fn.assert_not_called()
        for item in self.make_store.call_args_list:
            self.assertEqual(item, call(armed=False))
        self.assertEqual(self.app.store.method_calls, [])
        for method in self.storage.method_calls:
            self.assertIn(method[0], ("inspect", "read"))
        self.assertFalse(self.app.checked)
        self.assertTrue(self.app.ram_backup)

    @contextlib.contextmanager
    def pair(self):
        server, host = socket.socketpair()

        def worker():
            with server:
                diag.exchange(server, self.app, self.pub)

        with ThreadPoolExecutor(max_workers=1) as pool:
            completed = pool.submit(worker)
            try:
                with host:
                    host.settimeout(4)
                    yield host
            finally:
                completed.result(timeout=6)

    def ask(self, command):
        with self.pair() as host:
            reply = client.request(host, self.key, command)
            self.assertEqual(host.recv(1), b"", "one response per connection")
        wire = json.dumps(reply)
        for hidden in (PRIVATE, self.app.ip, str(self.key), str(self.pub)):
            self.assertNotIn(hidden, wire)
        return reply

    @staticmethod
    def nonce(host):
        data = bytearray()
        while len(data) < 32:
            chunk = host.recv(32 - len(data))
            if not chunk:
                raise AssertionError("missing challenge")
            data.extend(chunk)
        return bytes(data)

    def packet(self, nonce, index, key=None):
        cmd = bytes([index])
        return cmd + client._sign(key or self.key, b"Iceland-USB-Diag-v1\x00" + nonce + cmd)

    def test_e2e_status_only_coarse_fields(self):
        self.assertEqual(client.MAC, diag.ncm.HOST_MAC)
        self.assertEqual((client.ADDRESS, client.PORT), (diag.ncm.ADDRESS, diag.PORT))
        self.app.ssid = PRIVATE
        result = self.ask("status")
        self.assertEqual(
            result,
            {
                "mode": "ram-readonly",
                "api": 1,
                "battery": 73,
                "busy": False,
                "ready": False,
                "ram_copy": True,
                "clock_synced": False,
                "slot_b": True,
                "rows": ["ok", "run", "wait", "unknown"],
                "events": [],
                "wifi": WIFI,
            },
        )
        self.make_store.assert_not_called()
        self.scan.assert_not_called()
        self.verify.assert_not_called()
        self.assertFalse(self.app.recheck.is_set())

    def test_status_events_are_bounded_and_allowlisted(self):
        self.app.clock_synced = True
        self.assertTrue(self.ask("status")["clock_synced"])
        self.app.history = ("probe-ok",) * 17 + (PRIVATE, "join-failed", "space-occupied", self.app.ip, {})
        self.assertEqual(self.ask("status")["events"], ["probe-ok"] * 7 + ["join-failed", "space-occupied"])

    def test_capacity_stop_uses_fixed_reasons_and_keeps_info_rows(self):
        self.app.rows = [(PRIVATE, state, PRIVATE) for state in ("ok", "info", "info", "bad")]
        self.app.history = ("capacity-insufficient", PRIVATE, "layout-unqualified")
        result = self.ask("status")
        self.assertEqual(result["events"], ["capacity-insufficient", "layout-unqualified"])
        self.assertEqual(result["rows"], ["ok", "info", "info", "bad"])
        self.assertNotIn(PRIVATE, repr(result))

    def test_e2e_space_summary_only_over_a_fake_tail(self):
        chunk = 4 << 20
        zero = bytes(chunk)
        first = PRIVATE.encode().ljust(chunk, b"\0")
        self.storage.read.side_effect = lambda offset, size: first if offset == 0 else zero
        reply = self.ask("space")
        self.make_store.assert_called_once_with(armed=False)
        self.assertEqual(reply["nonzero_pages"], 1)
        self.assertEqual(reply["ranges"], [[0, 0]])
        self.assertEqual(reply["head"], "UNKNOWN")
        self.assertFalse(reply["owned"] or reply["proof_valid"])
        self.assertTrue(reply["occupied"])
        self.assertEqual(
            self.storage.read.call_args_list, [call(offset, chunk) for offset in range(0, 512 << 20, chunk)]
        )

    def test_wrong_storage_target_and_fault_hide_all_details(self):
        for attr, value in (
            ("slot", "a"),
            ("mode", "simulation"),
            ("model", PRIVATE),
            ("boot_environment", "other-linux"),
        ):
            self.storage.inspect.return_value = dict(TARGET, **{attr: value})
            self.assertEqual(self.ask("space"), {"error": "diagnostic-failed"})
        self.storage.read.assert_not_called()
        self.storage.inspect.return_value = TARGET
        self.storage.read.side_effect = OSError(PRIVATE)
        self.assertEqual(self.ask("space"), {"error": "diagnostic-failed"})

    def test_e2e_scan_and_package_verification_never_authorize(self):
        result = self.ask("scan")
        self.assertEqual(result, {"found": 2, "wpa2": 1, "connected": True, "wifi": WIFI,
                                  "by_band": {"2.4 GHz": 1, "5 GHz": 1, "6 GHz": 0, "unknown": 0},
                                  "connected_band": "5 GHz"})
        self.assertNotIn("5180", repr(result))
        self.link.return_value = PRIVATE
        self.assertEqual(self.ask("scan")["connected_band"], "")
        self.scan.side_effect = diag.wifi.WifiError(PRIVATE)
        self.assertEqual(self.ask("scan"), {"error": "scan-unavailable", "wifi": WIFI})
        self.assertEqual(self.ask("verify"), {"provision": True, "offline": 37})
        self.provision.assert_called_once_with(Path("/opt/provision"), diag.updates.PUBLIC_KEY)
        self.verify.assert_called_once_with(Path("/opt/offline"), current=0)
        self.provision.side_effect = ValueError(PRIVATE)
        self.assertEqual(self.ask("verify"), {"error": "diagnostic-failed"})
        self.assertEqual(self.verify.call_count, 1)
        self.make_store.assert_not_called()
        self.assertFalse(self.app.recheck.is_set())

    def test_e2e_recheck_only_queues_on_idle_home(self):
        for state in ({"page": 1}, {"confirm": PRIVATE}, {"ssid": PRIVATE}, {"clock_input": ""}):
            with patch.dict(vars(self.app), state):
                self.assertEqual(self.ask("recheck"), {"error": "not-at-welcome"})
                self.assertFalse(self.app.recheck.is_set())
        self.assertEqual(self.ask("recheck"), {"queued": True})
        self.assertTrue(self.app.recheck.is_set())
        self.make_store.assert_not_called()
        self.verify.assert_not_called()
        self.assertEqual(self.app.page, 0)

    def test_busy_allows_only_status(self):
        self.app.busy = PRIVATE
        self.assertTrue(self.ask("status")["busy"])
        for cmd in ("space", "scan", "verify", "recheck"):
            self.assertEqual(self.ask(cmd), {"error": "busy"})
        self.make_store.assert_not_called()
        self.scan.assert_not_called()
        self.verify.assert_not_called()
        self.assertFalse(self.app.recheck.is_set())

    def test_bad_signature_wrong_key_tampering_and_arbitrary_data(self):
        other = self.key.with_name("wrong.pem")
        diag.updates._openssl("genpkey", "-algorithm", "ED25519", "-out", other)
        other.chmod(0o600)
        corruptions = (
            lambda n: b"\x01" + bytes(64),
            lambda n: self.packet(n, 1, other),
            lambda n: b"\x05" + self.packet(n, 1)[1:],
            lambda n: self.packet(n, 0),
            lambda n: self.packet(n, 6),
            lambda n: self.packet(n, 255),
            lambda n: self.packet(n, 1)[:-1],
            lambda n: b'{"op":"write","args":["/tmp"]}',
            lambda n: b"",
            lambda n: b"\x04" + client._sign(self.key, b"wrong domain" + n + b"\x04"),
        )
        with patch.object(diag, "report", wraps=diag.report) as report:
            for i, corrupt in enumerate(corruptions):
                with self.subTest(case=i), self.pair() as host:
                    host.sendall(corrupt(self.nonce(host)))
                    host.shutdown(socket.SHUT_WR)
                    self.assertEqual(host.recv(4096), b"")
            report.assert_not_called()
        self.assertFalse(self.app.recheck.is_set())

    def test_expired_or_pipelined_frame_never_runs_a_second_command(self):
        sock = Mock()
        with patch.object(diag.time, "monotonic", side_effect=[0, 9]):
            diag.exchange(sock, self.app, self.pub)
        sock.recv.assert_not_called()
        self.power.assert_not_called()
        # A peer sending another correctly signed command on the same
        # connection must not cause another dispatch.
        nonce = bytes(range(32))
        rest = bytearray(self.packet(nonce, 1) + self.packet(nonce, 5))

        def read(size):
            out = bytes(rest[:size])
            del rest[:size]
            return out

        sock.reset_mock()
        sock.recv.side_effect = read
        with patch.object(diag.secrets, "token_bytes", return_value=nonce):
            diag.exchange(sock, self.app, self.pub)
        self.assertEqual(sock.sendall.call_count, 2)
        self.assertEqual(len(rest), 65)
        self.power.assert_called_once()
        self.assertFalse(self.app.recheck.is_set())

    def test_replay_is_bound_to_the_server_nonce(self):
        with self.pair() as host:
            nonce = self.nonce(host)
            signed = self.packet(nonce, 5)
            host.sendall(signed[:20])
            host.sendall(signed[20:])
            self.assertEqual(json.loads(host.recv(4096)), {"queued": True})
        self.app.recheck.clear()
        with self.pair() as host:
            self.assertNotEqual(self.nonce(host), nonce)
            host.sendall(signed)
            self.assertEqual(host.recv(4096), b"")
        self.assertFalse(self.app.recheck.is_set())

    def test_disabled_modes_never_bind_or_expose_report(self):
        with (
            patch.object(diag.socket, "socket") as listener,
            patch.object(diag.threading, "Thread") as thread,
        ):

            def assert_disabled():
                self.assertFalse(diag.enabled(self.app))
                diag.start(self.app)
                diag.serve(self.app)
                for command in range(1, 6):
                    with self.assertRaises(ValueError):
                        diag.report(self.app, command)

            for field in ("preview", "operator"):
                with patch.object(self.app, field, True):
                    assert_disabled()
            with patch.object(self.app.store, "armed", True):
                assert_disabled()
            self.marker.touch()
            assert_disabled()
            self.marker.unlink()
            with patch.object(diag, "PUBLIC", self.pub.with_name("missing")):
                assert_disabled()
            link = self.pub.with_name("linked")
            link.symlink_to(self.pub)
            with patch.object(diag, "PUBLIC", link):
                assert_disabled()
            listener.assert_not_called()
            thread.assert_not_called()
            self.setup_link.assert_not_called()
        self.power.assert_not_called()

    def test_policy_change_while_client_waits_blocks_command(self):
        with self.pair() as host:
            nonce = self.nonce(host)
            self.marker.touch()
            host.sendall(self.packet(nonce, 5))
            self.assertEqual(json.loads(host.recv(4096)), {"error": "diagnostic-failed"})
        self.assertFalse(self.app.recheck.is_set())

    def test_oversized_or_invalid_json_fails_closed(self):
        for content in (PRIVATE * 500, float("nan"), bytes(8)):
            with patch.object(diag, "report", return_value={"large": content}):
                self.assertEqual(self.ask("status"), {"error": "diagnostic-failed"})

    def test_bind_strict_interface_address_and_scope(self):
        listener = Mock()
        with (
            patch.object(diag.socket, "if_nametoindex", return_value=11) as index,
            patch.object(diag.socket, "SO_BINDTODEVICE", 25, create=True),
        ):
            for name in ("wlan0", "usb0", "iceusb", "iceusb1\0", "iceusb10x", "iceusb1234567890"):
                with self.assertRaises(ValueError):
                    diag.bind_usb(listener, name)
            index.assert_not_called()
            self.assertEqual(diag.bind_usb(listener, "iceusb7"), 11)
            index.assert_called_once_with("iceusb7")
            self.assertEqual(
                listener.method_calls,
                [
                    call.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1),
                    call.setsockopt(socket.SOL_SOCKET, 25, b"iceusb7\0"),
                    call.bind(("fe80::2", 29253, 0, 11)),
                    call.listen(2),
                ],
            )
            listener.reset_mock()
            index.return_value = 0
            with self.assertRaises(ValueError):
                diag.bind_usb(listener, "iceusb7")
            listener.bind.assert_not_called()

    def test_no_listener_fallback_when_device_binding_fails(self):
        with (
            patch.object(diag.socket, "socket") as create,
            patch.object(diag.socket, "if_nametoindex", return_value=11),
            patch.object(diag.socket, "SO_BINDTODEVICE", 25, create=True),
        ):
            listener = create.return_value.__enter__.return_value
            listener.setsockopt.side_effect = [None, OSError(PRIVATE)]
            diag.serve(self.app)
            create.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
            listener.bind.assert_not_called()
            listener.listen.assert_not_called()
            listener.accept.assert_not_called()
            self.assertNotIn(PRIVATE, self.app.usb_state)

    def test_serve_only_link_local_peers_on_correct_scope(self):
        connections = [MagicMock() for _ in range(5)]
        peers = [
            ("fe80::1", 123, 0, 4),
            ("::1", 123, 0, 11),
            ("2001:db8::1", 123, 0, 11),
            ("::ffff:192.0.2.10", 123, 0, 11),
            ("fe80::1", 123, 0, 11),
        ]
        with (
            patch.object(diag.socket, "socket") as create,
            patch.object(diag, "bind_usb", return_value=11) as bind,
            patch.object(diag, "exchange") as exchange,
        ):
            listener = create.return_value.__enter__.return_value
            listener.accept.side_effect = [*zip(connections, peers), OSError(PRIVATE)]
            diag.serve(self.app)
            create.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
            bind.assert_called_once_with(listener, "iceusb7")
            exchange.assert_called_once_with(connections[-1], self.app, self.pub)
        self.assertNotIn(PRIVATE, self.app.usb_state)

    def test_serve_rejects_untrusted_boot_before_ncm_setup(self):
        with patch.object(diag.socket, "socket") as create:
            for prop, val in (
                ("slot", "a"),
                ("slot", None),
                ("model", PRIVATE),
                ("boot_environment", "other-linux"),
            ):
                self.identity.return_value = dict(TARGET, **{prop: val})
                diag.serve(self.app)
            self.identity.return_value = TARGET
            self.uid.return_value = 501
            diag.serve(self.app)
            create.assert_not_called()
            self.setup_link.assert_not_called()


if __name__ == "__main__":
    unittest.main()
