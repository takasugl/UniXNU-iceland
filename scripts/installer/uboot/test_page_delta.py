# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Synthetic caller memory only. No backing device or file system."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
CC = [os.environ.get('CXX', 'c++'), '-std=c++17', '-Wall', '-Wextra', '-Werror',
      '-O2', '-fno-exceptions', '-fno-rtti']


class Delta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.exe = cls.root/'delta'
        subprocess.run([*CC, HERE/'test_page_delta.cpp', '-o', cls.exe], check=True, timeout=45)

    def test_zero_init_and_unaligned_storage(self):
        subprocess.run([self.exe, 'init'], check=True, timeout=10)

    def test_little_endian_records_and_latest_versions(self):
        subprocess.run([self.exe, 'versions'], check=True, timeout=10)

    def test_out_of_range_null_and_full_rollback(self):
        subprocess.run([self.exe, 'rejected'], check=True, timeout=10)

    def test_collisions_overwrites_and_reuse(self):
        subprocess.run([self.exe, 'many'], check=True, timeout=15)

    def test_bad_index_and_record_numbers(self):
        subprocess.run([self.exe, 'bad-index'], check=True, timeout=10)

    def test_lookup_distinguishes_misses_from_corrupt_pages(self):
        subprocess.run([self.exe, 'lookup'], check=True, timeout=10)

    def test_invalid_journal_does_not_partially_commit_or_rollback(self):
        subprocess.run([self.exe, 'bad-journal'], check=True, timeout=10)

    def test_freestanding_no_allocators_or_dynamic_initializers(self):
        source = self.root/'kernel.cpp'
        obj = self.root/'kernel.o'
        source.write_text('''#include "IcelandPageDelta.h"
static iceland_volume::PageDelta delta;
extern "C" bool exercise(void *p, size_t bytes, const uint8_t *data, uint64_t n, bool keep) {
    return delta.init(p, bytes, 16) && delta.stage(n, data) && delta.find(n, true) &&
           (keep ? delta.commit() : delta.abort()) && delta.count() && delta.records();
}
''')
        subprocess.run([*CC, '-ffreestanding', '-nostdinc++', '-I', HERE, '-c', source, '-o', obj],
                       check=True, timeout=45)
        listing = subprocess.check_output(['nm', obj], text=True, timeout=10)
        for name in ('_GLOBAL__sub_I', '__cxx_global_var_init', '__cxa_guard', '_Zn', '_Zd',
                     'malloc', 'calloc', 'realloc', 'kalloc', 'kfree'):
            self.assertNotIn(name, listing)


if __name__ == '__main__':
    unittest.main()
