# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline USB diagnostic protocol tests. Only socketpair and disposable keys."""

import contextlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "linux"))
import usb_client as client

NONCE = bytes(range(32))
NIC = "en19: flags=8863\n\tether 02:49:43:45:02:01\n"


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.key = self.folder / "diagnostic.pem"
        self.pub = self.folder / "diagnostic.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.key], check=True)
        self.key.chmod(0o600)
        subprocess.run(["openssl", "pkey", "-in", self.key, "-pubout", "-out", self.pub], check=True)

    def exchange(self, command, response):
        with contextlib.ExitStack() as stack:
            peer, host = map(stack.enter_context, socket.socketpair())
            peer.settimeout(2)
            host.settimeout(3)
            peer.sendall(NONCE + response)
            peer.shutdown(socket.SHUT_WR)
            result = client.request(host, self.key, command)
            self.assertEqual(host.gettimeout(), 3)
            host.shutdown(socket.SHUT_WR)
            packet = bytearray()
            while data := peer.recv(128):
                packet.extend(data)
            return result, bytes(packet)

    def test_all_five_wire_commands_and_signatures(self):
        for index, name in enumerate(("status", "space", "scan", "verify", "recheck"), 1):
            with self.subTest(name=name):
                result, packet = self.exchange(name, b'{"ok":true,"count":3}\n')
                self.assertEqual(result, {"ok": True, "count": 3})
                self.assertEqual(len(packet), 65)
                self.assertEqual(packet[0], index)
                msg = self.folder / "input"
                sig = self.folder / "sig"
                msg.write_bytes(b"Iceland-USB-Diag-v1\0" + NONCE + bytes([index]))
                sig.write_bytes(packet[1:])
                verify = [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    self.pub,
                    "-rawin",
                    "-in",
                    msg,
                    "-sigfile",
                    sig,
                ]
                subprocess.run(verify, check=True, capture_output=True)
                msg.write_bytes(b"Iceland-USB-Diag-v1\0" + NONCE[::-1] + bytes([index]))
                self.assertNotEqual(subprocess.run(verify, capture_output=True, check=False).returncode, 0)

    def test_reply_size_limit_and_fail_closed(self):
        self.assertEqual(self.exchange("status", b"{}" + b" " * 4093 + b"\n")[0], {})
        for reply in (
            b"{}" + b" " * 4094 + b"\n",
            b"{}",
            b"[]\n",
            b"{bad json}\n",
            b'{"a":1,"a":2}\n',
            b'{"x":NaN}\n',
            b'{"x":1e400}\n',
            b'{"x":"\xff"}\n',
            b"{}\n{}\n",
        ):
            with self.subTest(length=len(reply)), self.assertRaises(client.DiagnosticError):
                self.exchange("scan", reply)

    def test_missing_nonce_or_invalid_command_sends_nothing(self):
        for command, nonce in (("status", NONCE[:31]), ("install", NONCE), ("", NONCE)):
            with contextlib.ExitStack() as stack:
                peer, host = map(stack.enter_context, socket.socketpair())
                peer.settimeout(1)
                peer.sendall(nonce)
                peer.shutdown(socket.SHUT_WR)
                with self.assertRaises(client.DiagnosticError):
                    client.request(host, self.key, command)
                host.shutdown(socket.SHUT_WR)
                self.assertEqual(peer.recv(1), b"")

    def test_key_permissions_and_type(self):
        self.key.chmod(0o644)
        with self.assertRaises(client.DiagnosticError):
            self.exchange("status", b"{}\n")
        self.key.chmod(0o400)
        self.assertEqual(self.exchange("status", b"{}\n")[0], {})
        link = self.folder / "link"
        link.symlink_to(self.key)
        with self.assertRaises(client.DiagnosticError):
            client._sign(link, b"message")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED448", "-out", link.with_suffix(".pem")], check=True
        )
        self.key = link.with_suffix(".pem")
        self.key.chmod(0o600)
        with self.assertRaises(client.DiagnosticError):
            self.exchange("status", b"{}\n")

    def test_partial_read_and_timeout(self):
        sock = Mock()
        sock.gettimeout.return_value = None
        sock.recv.side_effect = [NONCE[:1], NONCE[1:27], NONCE[27:], b'{"co', b'unt":3}', b"\n"]
        self.assertEqual(client.request(sock, self.key, "status"), {"count": 3})
        sock.sendall.assert_called_once()
        sock.reset_mock()
        sock.recv.side_effect = TimeoutError()
        with self.assertRaises(client.DiagnosticError):
            client.request(sock, self.key, "status")
        sock.sendall.assert_not_called()


class InterfaceTests(unittest.TestCase):
    def test_only_unique_matching_en_interface(self):
        self.assertEqual(client._interfaces("en0: flags=1\n\tether 00:00:00:00:00:00\n" + NIC), "en19")
        for bad in ("bridge0", "enX", "awdl0", "en1-test"):
            self.assertIsNone(client._interfaces(NIC.replace("en19", bad)))
        self.assertIsNone(client._interfaces(NIC.replace(":01", ":0100")))
        self.assertIsNone(client._interfaces("en0: flags=0\n" + NIC.replace("en19", "utun1")))
        with self.assertRaises(client.DiagnosticError):
            client._interfaces(NIC + NIC.replace("en19", "en8"))

    def test_wait_success_and_timeout_without_real_enumeration(self):
        with (
            patch.object(
                client.subprocess, "run", side_effect=[Mock(stdout=b""), Mock(stdout=NIC.encode())]
            ) as run,
            patch.object(client.time, "sleep") as sleep,
        ):
            self.assertEqual(client.find_interface(1), "en19")
            self.assertEqual(run.call_args.args[0], ["/sbin/ifconfig", "-a"])
            sleep.assert_called_once()
        with (
            patch.object(client.subprocess, "run", return_value=Mock(stdout=b"")),
            patch.object(client.time, "monotonic", side_effect=[0, 0, 3]),
            self.assertRaises(client.DiagnosticError),
        ):
            client.find_interface(2)
        for invalid in (-1, float("inf"), float("nan")):
            with self.assertRaises(client.DiagnosticError):
                client.find_interface(invalid)

    def test_cli_fixed_endpoint_and_escaped_output(self):
        output = io.StringIO()
        data = {"status": "测试\n\x1b[31m"}
        with (
            patch.object(client, "find_interface", return_value="en19") as find,
            patch.object(client.socket, "if_nametoindex", return_value=21) as index,
            patch.object(client.socket, "socket") as create,
            patch.object(client, "request", return_value=data) as request,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(client.main(["verify", "--key", "mock-key", "--wait", "3"]), 0)
            find.assert_called_once_with(3)
            index.assert_called_once_with("en19")
            create.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
            sock = create.return_value.__enter__.return_value
            sock.connect.assert_called_once_with(("fe80::2", 29253, 0, 21))
            request.assert_called_once_with(sock, Path("mock-key"), "verify")
        self.assertTrue(output.getvalue().isascii())
        self.assertNotIn("\x1b", output.getvalue())
        self.assertEqual(json.loads(output.getvalue()), data)


if __name__ == "__main__":
    unittest.main()
