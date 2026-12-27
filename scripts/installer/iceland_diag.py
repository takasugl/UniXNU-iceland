# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Optional USB-only health reports in the non-operator RAM environment.
No shell, files, raw logs, input injection, writes, reboot or Wi-Fi listener.
"""

from ipaddress import IPv6Address
import json
import os
from pathlib import Path
import re
import secrets
import socket
import threading
import time

import iceland_center as center
import iceland_health as health
import iceland_ncm as ncm
import iceland_update as updates
import iceland_wifi as wifi

PUBLIC = Path("/etc/iceland/usb-host.pub")
OPERATOR = Path("/etc/iceland/operator-enabled")
DOMAIN = b"Iceland-USB-Diag-v1\x00"
PORT = 29253
STATES = ("wait", "run", "ok", "bad", "info")
EVENTS = {
    "probe-ok",
    "probe-failed",
    "device-failed",
    "space-failed",
    "space-occupied",
    "capacity-insufficient",
    "layout-unqualified",
    "backup-failed",
    "update-failed",
} | {
    name + "-" + outcome
    for name in ("scan", "join", "check", "online", "offline")
    for outcome in ("ok", "failed")
}


def enabled(app):
    return (
        not app.preview
        and not app.operator
        and not app.store.armed
        and not OPERATOR.exists()
        and PUBLIC.is_file()
        and not PUBLIC.is_symlink()
    )


def report(app, number):
    if not enabled(app):
        raise ValueError("disabled")
    if number == 1:
        # Only fixed identifiers and coarse values. Never send message text,
        # user input, addresses, SSIDs, kernel output or partition contents.
        return dict(
            mode="ram-readonly",
            api=1,
            battery=center.battery_percent(),
            busy=bool(app.busy),
            ready=bool(app.checked),
            ram_copy=bool(app.ram_backup),
            clock_synced=getattr(app, "clock_synced", False) is True,
            slot_b=app.model.get("slot") == "b",
            rows=[state if state in STATES else "unknown" for _, state, _ in app.rows[:4]],
            events=[
                code for code in getattr(app, "history", ())[-12:] if type(code) is str and code in EVENTS
            ],
            wifi=health.wireless(),
        )
    if app.busy:
        return dict(error="busy")
    if number == 2:
        store = center.Store(armed=False)
        info = store.inspect()
        center.require(
            info["slot"] == "b"
            and info["boot_environment"] == "uboot-ram"
            and info["mode"] == "live"
            and info["model"] == "OPD2513",
            "wrong target",
        )
        return dict(owned=info["owned"], occupied=info["occupied"], **health.storage(store))
    if number == 3:
        try:
            nets = wifi.scan()
        except wifi.WifiError:
            return dict(error="scan-unavailable", wifi=health.wireless())
        connected = bool(wifi.status())
        radio = wifi.connected_band() if connected else ''
        counts = dict.fromkeys((*wifi.BANDS, "unknown"), 0)
        for net in nets:
            counts[wifi.band(net) or "unknown"] += 1
        return dict(
            by_band=counts,
            connected_band=radio if radio in wifi.BANDS else "",
            found=len(nets),
            wpa2=sum(n["security"] == wifi.WPA2 for n in nets),
            connected=connected,
            wifi=health.wireless(),
        )
    if number == 4:
        # This separate verification never marks the UI checks as passed.
        center.provision_files(Path("/opt/provision"), updates.PUBLIC_KEY)
        local = updates.verify(Path("/opt/offline"), current=0)
        return dict(provision=True, offline=local["version"])
    if number == 5:
        if app.page != 0 or app.confirm or app.ssid or app.clock_input is not None:
            return dict(error="not-at-welcome")
        app.recheck.set()
        return dict(queued=True)
    raise ValueError("unsupported request")


def exchange(conn, app, public_key):
    """Only serve one fixed-size, challenge-bound command per connection."""
    nonce = secrets.token_bytes(32)
    conn.settimeout(5)
    conn.sendall(nonce)
    end = time.monotonic() + 8
    data = bytearray()
    while len(data) < 65:
        remaining = end - time.monotonic()
        if remaining <= 0:
            return
        conn.settimeout(remaining)
        chunk = conn.recv(65 - len(data))
        if not chunk:
            return
        data.extend(chunk)
    if data[0] not in (1, 2, 3, 4, 5):
        return
    try:
        updates._authenticate(DOMAIN + nonce + bytes(data[:1]), bytes(data[1:]), public_key)
    except Exception:
        return
    try:
        reply = (
            json.dumps(
                report(app, data[0]), ensure_ascii=True, allow_nan=False, separators=(",", ":")
            ).encode("ascii")
            + b"\n"
        )
        if len(reply) > 4096:
            raise ValueError("oversize")
    except Exception:
        reply = b'{"error":"diagnostic-failed"}\n'
    conn.settimeout(4)
    conn.sendall(reply)


def bind_usb(server, iface):
    center.require(re.fullmatch(r"iceusb[0-9]{1,9}", iface), "wrong diagnostic link")
    scope = socket.if_nametoindex(iface)
    center.require(scope > 0, "missing interface")
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode("ascii") + b"\0")
    server.bind((ncm.ADDRESS, PORT, 0, scope))
    server.listen(2)
    return scope


def serve(app):
    stage = "U01"
    try:
        center.require(enabled(app) and os.geteuid() == 0, "not a read-only build")
        identity = center.probe._identity()
        center.require(
            identity["model"] == "OPD2513"
            and identity["slot"] == "b"
            and identity["boot_environment"] == "uboot-ram",
            "wrong boot",
        )
        stage = "U02"
        iface = ncm.setup()
        stage = "U03"
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server:
            scope = bind_usb(server, iface)
            app.usb_state = "USB 诊断就绪"
            stage = "U04"
            while enabled(app):
                conn, peer = server.accept()
                with conn:
                    if peer[3] != scope or not IPv6Address(peer[0]).is_link_local:
                        continue
                    try:
                        exchange(conn, app, PUBLIC)
                    except OSError:
                        continue
    except Exception:
        app.usb_state = "USB 诊断 " + stage


def start(app):
    if enabled(app):
        app.usb_state = "USB 准备中"
        threading.Thread(target=serve, args=(app,), daemon=True).start()
