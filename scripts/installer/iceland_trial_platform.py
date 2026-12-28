# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Single-variable hardware profile trial on a previously authenticated ADT."""
import struct

import iceland_adt as adt


def native_trial(tree):
    """Change only the virtual machine marker on a physical OPD2513."""
    adt.require_template(tree)
    key = b'vmm-present'
    if tree.count(key.ljust(32, b'\0')) != 1:
        raise ValueError('ambiguous VM flag')
    pos = 0
    found = []

    def visit(parents):
        nonlocal pos
        n, children = adt.NODE.unpack_from(tree, pos)
        pos += adt.NODE.size
        for i in range(n):
            raw, size = adt.PROPERTY.unpack_from(tree, pos)
            pos += adt.PROPERTY.size
            if not i:
                name = tree[pos:pos+size].rstrip(b'\0')
            if raw.rstrip(b'\0') == key:
                if (parents != (adt.ROOT,) or name != b'defaults' or size != 4 or
                        struct.unpack_from('<I', tree, pos)[0] != 1):
                    raise ValueError('unexpected VM flag')
                found.append(pos)
            pos += (size + 3) & ~3
        for _ in range(children):
            visit((*parents, name))

    visit(())
    offset, = found
    out = tree[:offset] + bytes(1) + tree[offset+1:]
    adt.require_template(out)
    return out
