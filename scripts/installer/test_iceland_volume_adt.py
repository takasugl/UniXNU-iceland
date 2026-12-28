# SPDX-License-Identifier: BSD-2-Clause-Patent
import unittest
from test_iceland_adt import TARGETS, _node, _root
import iceland_volume_adt as boot
import iceland_volume as volume

ROOT = volume.IDS['Macintosh HD'].encode()
GROUP = volume.DATA.encode()
MATCH = (b'<dict><key>IOProviderClass</key><string>IOMedia</string><key>IOPropertyMatch</key>'
         b'<dict><key>UUID</key><string>' + ROOT + b'</string></dict></dict>\0')


def make(first=ROOT, second=ROOT, match=MATCH):
    return _root(_node(b'chosen', TARGETS + ((b'root-matching', match),
                 (b'boot-uuid', first+b'\0'), (b'apfs-preboot-uuid', second+b'\0'))))


class VolumeGroup(unittest.TestCase):
    def test_only_group_directory_changes(self):
        self.assertEqual(boot.prepare(make()), make(GROUP, GROUP))
        self.assertEqual(boot.prepare(make()).count(ROOT), 1)

    def test_wrong_origin(self):
        for data in (make(first=GROUP), make(second=GROUP), make(first=b'x'), make(match=MATCH[:-1]),
                     make(match=MATCH.replace(ROOT, GROUP)), make()[:-1],
                     make().replace(b'chosen',b'parent'), make().replace(b'boot-uuid',b'boot-uuiD')):
            with self.assertRaises(ValueError):
                boot.prepare(data)
