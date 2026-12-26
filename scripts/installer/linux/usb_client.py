#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only Iceland USB NCM diagnostic client for macOS.

Example: python3 usb_client.py status --key "$HOME/.ssh/iceland-diag.pem" --wait 30
Use a dedicated Ed25519 private key in PEM format and OpenSSL 3 or later.
Only its public key belongs on the tablet. The challenge authenticates this
host to the tablet. Use a physically trusted USB connection: replies are
untrusted diagnostics, never authorization to write storage.
"""

import argparse
import json
import math
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

COMMANDS = {"status": 1, "space": 2, "scan": 3, "verify": 4, "recheck": 5}
DOMAIN = b"Iceland-USB-Diag-v1\x00"
MAC = "02:49:43:45:02:01"
ADDRESS = "fe80::2"
PORT = 29253
MAX_REPLY = 4096
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


class DiagnosticError(Exception):
    """The designated NCM link, local key or response could not be validated."""


def _interfaces(text):
    found = set()
    name = None
    for line in text.splitlines():
        if line and not line[0].isspace():
            match = re.match(r"^(en[0-9]+):(?:\s|$)", line)
            name = match[1] if match else None
        elif name and line.lower().split()[:2] == ["ether", MAC]:
            found.add(name)
    if len(found) > 1:
        raise DiagnosticError("Multiple Iceland USB NCM interfaces. Connect only one tablet.")
    return next(iter(found), None)


def find_interface(wait=0):
    if not math.isfinite(wait) or wait < 0:
        raise DiagnosticError("--wait must be a finite nonnegative number of seconds")
    deadline = time.monotonic() + wait
    while True:
        remaining = deadline - time.monotonic()
        if wait and remaining <= 0:
            raise DiagnosticError("Iceland USB NCM interface not found")
        try:
            result = subprocess.run(
                ["/sbin/ifconfig", "-a"],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=min(3, max(0.01, remaining)) if wait else 3,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise DiagnosticError("Cannot enumerate network interfaces") from exc
        name = _interfaces(result.stdout.decode("ascii", errors="replace"))
        if name:
            return name
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DiagnosticError("Iceland USB NCM interface not found")
        time.sleep(min(0.25, remaining))


def _private_key(key):
    try:
        fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not (
                stat.S_ISREG(info.st_mode)
                and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
                and 0 < info.st_size <= 4096
            ):
                raise DiagnosticError("Expected an owner-only regular private key with mode 0400 or 0600")
            data = stream.read(4097)
            if len(data) != info.st_size:
                raise DiagnosticError("Private key changed during read")
            return data
    except OSError as exc:
        raise DiagnosticError("Cannot open the owner-only diagnostic key") from exc


def _openssl(key_bytes, *args):
    try:
        # The key is piped to OpenSSL. Its path and contents stay out of argv.
        proc = subprocess.run(
            ["openssl", *args, "-passin", "pass:"],
            input=key_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=8,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DiagnosticError("OpenSSL 3+ and a dedicated Ed25519 PEM key are required") from exc
    return proc.stdout


def _sign(key, data):
    private = _private_key(key)
    public = _openssl(private, "pkey", "-pubout", "-outform", "DER")
    if len(public) != len(ED25519_SPKI) + 32 or not public.startswith(ED25519_SPKI):
        raise DiagnosticError("Expected an Ed25519 key")
    # Ed25519 one-shot signing needs a seekable input. Only the public
    # challenge, command and protocol tag go into this temporary file.
    with tempfile.TemporaryDirectory(prefix="iceland-diag-") as directory:
        msg = Path(directory) / "challenge"
        msg.write_bytes(data)
        signature = _openssl(private, "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin", "-in", msg)
    if len(signature) != 64:
        raise DiagnosticError("Unexpected Ed25519 signature length")
    return signature


def _receive(connection, limit, deadline, *, line=False):
    buf = bytearray()
    while len(buf) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DiagnosticError("USB diagnostic response timed out")
        connection.settimeout(remaining)
        chunk = connection.recv(limit - len(buf))
        if not chunk:
            raise DiagnosticError("Incomplete USB diagnostic response")
        buf.extend(chunk)
        if line and b"\n" in chunk:
            if buf.index(b"\n") != len(buf) - 1:
                raise DiagnosticError("Unexpected data after diagnostic response")
            return bytes(buf[:-1])
    if line:
        raise DiagnosticError("USB diagnostic response exceeds 4096 bytes")
    return bytes(buf)


def _unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise DiagnosticError("Duplicate diagnostic response key")
    return fields


def request(connection, key, command):
    """Send one fixed read-only command over a connected socket. Caller owns it."""
    if command not in COMMANDS:
        raise DiagnosticError("Unsupported diagnostic command")
    index = bytes([COMMANDS[command]])
    old_timeout = connection.gettimeout()
    try:
        nonce = _receive(connection, 32, time.monotonic() + 8)
        signature = _sign(key, DOMAIN + nonce + index)
        connection.settimeout(5)
        connection.sendall(index + signature)
        raw = _receive(connection, MAX_REPLY, time.monotonic() + 120, line=True)
    except OSError as exc:
        raise DiagnosticError("USB diagnostic connection failed or timed out") from exc
    finally:
        connection.settimeout(old_timeout)
    try:
        result = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
        if not isinstance(result, dict):
            raise DiagnosticError("Expected a JSON object")
        json.dumps(result, ensure_ascii=True, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise DiagnosticError("Invalid ASCII JSON response") from exc
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--wait", type=float, default=0, metavar="SECONDS")
    args = parser.parse_args(argv)
    try:
        name = find_interface(args.wait)
        scope = socket.if_nametoindex(name)
        if scope <= 0:
            raise DiagnosticError("Cannot determine the USB interface scope")
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            connection.connect((ADDRESS, PORT, 0, scope))
            result = request(connection, args.key, args.command)
        print(json.dumps(result, ensure_ascii=True, allow_nan=False, sort_keys=True))
        return 0
    except (DiagnosticError, OSError) as exc:
        print(f"USB diagnostic failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
