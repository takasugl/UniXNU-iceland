# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Sample network time for an unset RTC. SNTP agreement is not authentication.

Only the caller can apply a result. All subsequent HTTPS checks remain required.
"""
import os
import queue
import socket
import threading
import time
from ipaddress import IPv4Address

_SERVERS = ("ntp.aliyun.com", "time1.cloud.tencent.com", "ntp.ntsc.ac.cn")
_BUDGET = 4.0
_FIRST, _LIMIT = 1767225600, 4102444800  # 2026 through 2099 UTC


def _timestamp(raw):
    # The supported window spans less than one 2**32-second NTP era.
    # Unfold around 2026 independently of the machine's wall clock.
    seconds, fraction = divmod(int.from_bytes(raw, "big"), 1 << 32)
    return _FIRST + (seconds - 2208988800 - _FIRST) % (1 << 32) + fraction / (1 << 32)


def _sample(host, deadline, done):
    if done.is_set():
        return None
    ip = IPv4Address(socket.gethostbyname(host))
    if not ip.is_global or ip.is_multicast:
        return None
    nonce = os.urandom(8)
    request = b"\x23" + bytes(39) + nonce
    left = deadline - time.monotonic()
    if left <= 0 or done.is_set():
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(left)
        udp.connect((str(ip), 123))  # Only accept datagrams from this peer.
        start = time.monotonic()
        if udp.send(request) != 48:
            return None
        data = udp.recv(49)
        end = time.monotonic()
    if (end > deadline or len(data) != 48 or data[0] >> 6 == 3 or
            data[0] & 63 not in (0x1C, 0x24) or not 1 <= data[1] <= 15 or
            data[24:32] != nonce or not any(data[32:40]) or not any(data[40:48])):
        return None
    received, sent = _timestamp(data[32:40]), _timestamp(data[40:48])
    if not (_FIRST <= received <= sent < _LIMIT and sent - received <= end - start + 0.01):
        return None
    # Compare offsets from monotonic time so delayed responses do not age
    # the earlier samples. Both timestamps are in the server's clock.
    return ip, ((received - start) + (sent - end)) / 2


def network_time() -> float | None:
    """Return current Unix seconds when two distinct providers agree within 2 s."""
    deadline = time.monotonic() + _BUDGET
    replies = queue.Queue()
    done = threading.Event()

    def query(host):
        try:
            result = _sample(host, deadline, done)
        except (OSError, ValueError):
            result = None
        replies.put(result)

    # DNS is blocking and ignores socket timeouts. Daemon workers keep
    # stalled lookups out of the UI's wait and cannot hold up shutdown.
    samples = []
    try:
        for host in _SERVERS:
            threading.Thread(target=query, args=(host,), daemon=True).start()
        for _ in _SERVERS:
            result = replies.get(timeout=max(0, deadline - time.monotonic()))
            if result is None:
                continue
            ip, offset = result
            for other, previous in samples:
                if ip != other and abs(offset - previous) <= 2:
                    now = time.monotonic()
                    value = now + (offset + previous) / 2
                    return value if now <= deadline and _FIRST <= value < _LIMIT else None
            samples.append(result)
    except (queue.Empty, RuntimeError):
        pass
    finally:
        done.set()
    return None
