#!/usr/bin/python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""BusyBox udhcpc hook. Accept only IPv4 parameters, never shell fragments."""
from ipaddress import IPv4Address, IPv4Interface
import os
from pathlib import Path
import re
import subprocess
import sys


def configure(action, params, invoke=subprocess.run, resolv=Path('/etc/resolv.conf')):
    if action not in ('bound', 'renew', 'deconfig'):
        return
    interface = params['interface']
    if not re.fullmatch(r'wl[a-zA-Z0-9_.-]{1,13}', interface):
        raise ValueError('unexpected interface')
    if action != 'deconfig':
        address = str(IPv4Interface(f"{params['ip']}/{params['subnet']}"))
        routers = [str(IPv4Address(item)) for item in params.get('router', '').split()]
        servers = [str(IPv4Address(item)) for item in params.get('dns', '').split()[:3]]
    invoke(['/usr/sbin/ip', '-4', 'addr', 'flush', 'dev', interface], check=True)
    if action == 'deconfig':
        resolv.write_text('')
        return
    invoke(['/usr/sbin/ip', 'addr', 'add', address, 'dev', interface], check=True)
    if routers:
        invoke(['/usr/sbin/ip', 'route', 'replace', 'default', 'via', routers[0], 'dev', interface], check=True)
    resolv.write_text(''.join(f'nameserver {server}\n' for server in servers))


if __name__ == '__main__':
    configure(sys.argv[1], os.environ)
