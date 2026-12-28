# SPDX-License-Identifier: BSD-2-Clause-Patent
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import build_trial_log as build
import trial_dma as dma
import trial_log as log


class Scratch(unittest.TestCase):
    def test_window(self):
        source = """
#include <stdint.h>
#include <assert.h>
static int early(uint64_t start, uint64_t end) { return %s; }
static int single(uint64_t pa) { return %s; }
int main(void) {
    const uint64_t base = 0x82900000, end = base+0x20000;
    assert(early(base,end));
    assert(!early(base,0) && !early(base,base) && !early(base,end+4096));
    assert(!early(base-4096,end) && !early(base+4096,end));
    for (uint64_t pa=base-65536; pa<end+65536; pa+=4096) {
        assert(single(pa) == (pa>=base && pa<end));
        assert(!single(pa+0x100000000ULL));
    }
    assert(!single(0x82921000) && !single(0x01D84000));
}
""" % (dma.EARLY, dma.PAGE)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'scope.c').write_text(source)
            subprocess.run(['cc','-std=c11','-Werror','-Wall','-Wextra','scope.c','-o','scope'],
                           cwd=root, check=True)
            subprocess.run([root/'scope'], check=True)

    def test_drift(self):
        with self.assertRaises(ValueError):
            dma.mapped(b'unreviewed template')
        with self.assertRaises(ValueError):
            dma.driver(b'unreviewed scratch')
        with self.assertRaises(ValueError):
            build.compile_unit(None, None, None, dma=1)

    @unittest.skipUnless(os.getenv('ICE_PLUS37_TREE'), 'private plus37 tree required')
    def test_pair(self):
        tree = Path(os.environ['ICE_PLUS37_TREE'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work, folder = root/'build', root/'mock'
            token = log.backup(folder, bytes(log.SIZE*2))
            result = build.compile_unit(tree, work, folder, dma=True)
            self.assertFalse(result['authorized'] or result['board_tested'])
            self.assertEqual(result['pmap_object'], dma.ram.sha((work/'mapped/pmap.o').read_bytes()))
            old = build.instrument((tree/dma.ram.SOURCE).read_bytes(), token)
            new = (work/'capture/pe_kprintf.c').read_bytes()
            self.assertEqual(new, dma.driver(old))
            self.assertEqual(new.count(b'ml_io_map_wcomb('), 1)
            self.assertEqual(new.replace(b'ml_io_map_wcomb(', b'ml_io_map('), old)
            for bad in (new, old.replace(b'0x20000UL', b'0x40000UL'), old.replace(b'0x82900000', b'0x82920000')):
                with self.assertRaises(ValueError):
                    dma.driver(bad)
            data = (work/'mapped/pmap.c').read_text()
            self.assertEqual(data.replace(' || '+dma.EARLY, '').replace(' || '+dma.PAGE, ''),
                             (tree/dma.SOURCE).read_text())
            with self.assertRaises(ValueError):
                dma.mapped(data.encode())


if __name__ == '__main__':
    unittest.main()
