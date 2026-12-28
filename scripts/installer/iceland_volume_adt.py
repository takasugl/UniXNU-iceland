# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bind the fixed unified APFS boot directory independently of root matching."""
import iceland_adt as adt
from iceland_layout import require
from iceland_volume import DATA, IDS


def prepare(tree):
    """For a previously authenticated legacy template only. Never change root selection."""
    adt.require_template(tree)
    chosen = {}
    adt._offsets(tree, chosen=chosen)
    system = IDS['Macintosh HD'].encode('ascii')
    group = DATA.encode('ascii')
    require(len(system) == len(group) == 36 and system != group, 'unexpected fixed volume profile')
    match = (b'<dict><key>IOProviderClass</key><string>IOMedia</string><key>IOPropertyMatch</key>'
             b'<dict><key>UUID</key><string>' + system + b'</string></dict></dict>\0')
    result = bytearray(tree)
    for key in (b'root-matching', b'boot-uuid', b'apfs-preboot-uuid'):
        require(key in chosen, 'missing chosen volume property')
        start, end = chosen[key]
        if key == b'root-matching':
            require(tree[start:end] == match, 'unexpected System match')
        else:
            # Both values identify the group directory on Preboot, not
            # the UUID of the Preboot filesystem itself.
            require(tree[start:end] == system + b'\0', 'not a legacy System identifier')
            result[start:end] = group + b'\0'
    out = bytes(result)
    adt.require_template(out)
    return out
