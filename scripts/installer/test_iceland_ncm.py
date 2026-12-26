# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Offline USB gadget tests. No real sysfs, mounts, devices or sockets."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import iceland_ncm as ncm


class UsbNcmTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sys = Path(tmp.name) / 'sys'
        proc = Path(tmp.name) / 'proc'
        self.root = sys / 'kernel/config'
        self.root.mkdir(parents=True)
        self.gadget = self.root / 'usb_gadget' / ncm._NAME
        self.fn = self.gadget / 'functions' / ncm._FUNCTION
        self.net = sys / 'class/net/iceusb3'
        self.udc = sys / 'class/udc/a600000.usb'
        (self.udc / 'gadget').mkdir(parents=True)
        (self.udc / 'function').write_text('')
        self.info = proc / 'self/mountinfo'
        self.info.parent.mkdir(parents=True)
        self.info.write_text('1 0 0:1 / / rw - rootfs rootfs rw\n2 1 0:2 / /run rw - tmpfs tmpfs rw\n')
        (proc / 'net').mkdir()
        self.table = proc / 'net/if_inet6'
        self.conf = proc / 'sys/net/ipv6/conf' / self.net.name
        self.compat = sys / 'firmware/devicetree/base/compatible'
        self.compat.parent.mkdir(parents=True)
        self.compat.write_bytes(b'oneplus,iceland-cn\0qcom,kaanapali\0')
        self.flags = '82'
        self.commands = []
        self.binds = 0
        self.write = ncm._write
        for mock in (patch.object(ncm, '_SYS', sys), patch.object(ncm, '_PROC', proc),
                     patch.object(ncm.platform, 'system', return_value='Linux'),
                     patch.object(ncm.platform, 'machine', return_value='aarch64'),
                     patch.object(ncm.os, 'geteuid', return_value=0),
                     patch.object(ncm, '_write', side_effect=self.kernel_write),
                     patch.object(ncm.subprocess, 'run', side_effect=self.command),
                     patch.object(ncm.time, 'sleep')):
            mock.start()
            self.addCleanup(mock.stop)

    def command(self, args, **opts):
        self.assertTrue(opts['check'])
        self.assertIn(opts['timeout'], range(1, 11))
        self.commands.append(args)
        if args == ('/bin/mount', '-t', 'configfs', 'configfs', str(self.root)):
            with self.info.open('a') as f:
                f.write(f'3 1 0:3 / {self.root} rw - configfs configfs rw\n')
            (self.root / 'usb_gadget').mkdir()
        elif args == (ncm._IP, 'link', 'set', 'dev', self.net.name, 'up'):
            self.assertTrue(self.net.exists())
            for key in ('accept_ra', 'accept_redirects', 'autoconf'):
                self.assertEqual((self.conf / key).read_text(), '0\n')
        elif args == (ncm._IP, '-6', 'addr', 'replace', 'fe80::2/64', 'dev', self.net.name, 'nodad'):
            self.table.write_text(f'fe800000000000000000000000000002 0a 40 20 {self.flags} iceusb3\n')
        else:
            self.fail(f'unexpected command {args}')

    def kernel_write(self, path, value):
        if path.name == 'idVendor':
            for name in ('strings', 'functions', 'configs'):
                (self.gadget / name).mkdir()
            (self.gadget / 'UDC').write_text('\n')
        if path.parent == self.fn:
            self.assertFalse((self.gadget / 'configs/c.1' / self.fn.name).exists())
            if path.name in ('host_addr', 'dev_addr'):
                value = value.upper() + '\0'
        if path.name == 'UDC':
            self.assertEqual(value, self.udc.name)
            self.assertEqual((self.fn / 'ifname').read_text(), 'iceusb%d\n')
            self.assertTrue((self.gadget / 'configs/c.1' / self.fn.name).samefile(self.fn))
            self.assertFalse(self.net.exists())
            self.binds += 1
            self.net.mkdir(parents=True)
            self.conf.mkdir(parents=True)
            (self.net / 'address').write_text(ncm.DEVICE_MAC + '\n')
            (self.net / 'ifindex').write_text('10\n')
            (self.net / 'device').symlink_to(self.udc / 'gadget')
            (self.udc / 'function').write_text(ncm._NAME + '\n')
            (self.fn / 'ifname').write_text(self.net.name + '\n')
        self.write(path, value)

    def test_bind_reuse_and_repair_after_network_restart(self):
        self.assertEqual(ncm.setup(), 'iceusb3')
        self.assertNotEqual(ncm.DEVICE_MAC, ncm.HOST_MAC)
        self.assertEqual(ncm.HOST_MAC, '02:49:43:45:02:01')
        self.table.write_text('')
        self.assertEqual(ncm.setup(), 'iceusb3')
        self.assertEqual(self.binds, 1)
        self.assertEqual(len(self.commands), 5)
        self.assertIn('fe800000000000000000000000000002', self.table.read_text())

    def test_no_hardware_outside_maintenance(self):
        self.compat.write_bytes(b'qcom,kaanapali\0')
        with self.assertRaisesRegex(ncm.NCMError, 'device tree'):
            ncm.setup()
        self.compat.write_bytes(b'oneplus,iceland-cn\0qcom,kaanapali\0')
        self.info.write_text('1 0 0:1 / / rw - ext4 /dev/mock rw\n')
        with self.assertRaisesRegex(ncm.NCMError, 'RAM root'):
            ncm.setup()
        self.assertEqual(self.commands, [])

    def test_unavailable_and_ambiguous_controllers(self):
        extra = self.udc.parent / 'another'
        extra.mkdir()
        with self.assertRaisesRegex(ncm.NCMError, 'unexpected USB'):
            ncm.setup()
        extra.rmdir()
        self.udc.rename(self.udc.parent.parent / 'other-device')
        with self.assertRaisesRegex(ncm.NCMError, 'no peripheral'):
            ncm.setup()
        self.assertLessEqual(ncm.time.sleep.call_count, 75)
        self.assertFalse(self.gadget.exists())

    def test_does_not_replace_another_gadget(self):
        (self.udc / 'function').write_text('another\n')
        with self.assertRaisesRegex(ncm.NCMError, 'in use'):
            ncm.setup()
        self.assertFalse(self.gadget.exists())
        self.assertEqual((self.udc / 'function').read_text(), 'another\n')

    def test_refuse_modified_existing_gadget(self):
        ncm.setup()
        (self.gadget / 'functions/acm.usb0').mkdir()
        self.commands.clear()
        with self.assertRaisesRegex(ncm.NCMError, 'unexpected diagnostic'):
            ncm.setup()
        self.assertEqual(self.commands, [])
        self.assertEqual(self.binds, 1)

    def test_refuse_foreign_interface(self):
        ncm.setup()
        self.commands.clear()
        (self.fn / 'ifname').write_text('wlan0')
        with self.assertRaisesRegex(ncm.NCMError, 'unexpected NCM'):
            ncm.setup()
        (self.fn / 'ifname').write_text('iceusb3')
        (self.net / 'device').unlink()
        (self.net / 'device').symlink_to(self.udc)
        with self.assertRaisesRegex(ncm.NCMError, 'not owned'):
            ncm.setup()
        self.assertEqual(self.commands, [])

    def test_refuse_unusable_ipv6_address(self):
        for flags in ('c0', '88'):
            self.flags = flags
            with self.assertRaisesRegex(ncm.NCMError, 'address unavailable'):
                ncm.setup()

    def test_bounded_command_timeout(self):
        ncm.subprocess.run.side_effect = subprocess.TimeoutExpired('mount', 5)
        with self.assertRaises(ncm.NCMError):
            ncm.setup()
        self.assertFalse(self.gadget.exists())


if __name__ == '__main__':
    unittest.main()
