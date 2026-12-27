# SPDX-License-Identifier: BSD-2-Clause-Patent
import unittest
from unittest.mock import patch

import iceland_volume_mount as m


class MountPolicy(unittest.TestCase):
    def test_no_device_or_cross_container_write(self):
        for target in (('main', 0), ('main', 3), ('isc', 0), ('isc', 1), ('main', -1),
                       ('main', True), ('os', 0), ('unknown', 1)):
            with self.assertRaises(ValueError):
                m.options(*target, write=True)
        self.assertEqual(m.options('main', 1, write=True), 'readwrite,vol=1,nodev,nosuid,noexec')
        self.assertEqual(m.options('main', 2, write=False), 'ro,vol=2,nodev,nosuid,noexec')
        self.assertEqual(m.options('source', 0, write=False), 'ro,vol=0,nodev,nosuid,noexec')

    def test_no_mount_in_host_namespace(self):
        with patch.object(m.os, 'geteuid', return_value=0), patch.object(m.sys, 'platform', 'linux'), \
                patch.object(m.os, 'readlink', return_value='same'), self.assertRaises(ValueError):
            m.filler('/not-used')

    def test_source_windows(self):
        self.assertEqual(m.source(0), (1048576, 14493417472))
        self.assertEqual(m.source(2), (17411604480, 54525952))
        with self.assertRaises(ValueError):
            m.source(3)


if __name__ == '__main__':
    unittest.main()
