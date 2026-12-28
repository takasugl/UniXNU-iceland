# SPDX-License-Identifier: BSD-2-Clause-Patent
import struct
import unittest

from test_iceland_adt import _root, _node, TARGETS
import iceland_trial_platform as platform


def make(flag=1, extra=(), parent=False):
    props = ((b'sleep-disabled', struct.pack('<I', 1)),
             (b'vmm-present', struct.pack('<I', flag)),
             (b'kern.maxvnodes', struct.pack('<I', 78848)))
    defaults = _node(b'defaults', props)
    if parent:
        defaults = _node(b'other', (), (defaults,))
    return _root(_node(b'chosen', TARGETS + extra), defaults)


class Platform(unittest.TestCase):
    def test_one_field(self):
        self.assertEqual(platform.native_trial(make()), make(0))

    def test_reject(self):
        for tree in (make(0), make(2), make()[:-4], make(parent=True),
                     make(extra=((b'vmm-present', bytes(4)),)),
                     make().replace(b'vmm-present', b'vmm-absent!')):
            with self.assertRaises(ValueError):
                platform.native_trial(tree)
