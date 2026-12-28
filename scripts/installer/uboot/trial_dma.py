# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Opt-in, offline OPD2513 UFS scratch mapping for a paired trial kernel.

The existing plus37 scratch is reserved low RAM. Use outer-shareable normal
non-cacheable attributes there only. Keep the controller and guardian as
device memory. Retain the original barriers, transfer limits and read checks.
"""
import json
import os
from pathlib import Path

import rehearse_ram_log as ram
from trial_log import require

EARLY = '(start == 0x82900000ULL && end == 0x82920000ULL)'
PAGE = '(pa >= 0x82900000ULL && pa < 0x82920000ULL)'
SOURCE = Path('.cache/xnu-work/osfmk/arm/pmap/pmap.c')
OBJECT = ram.OBJECT.parents[2]/'osfmk/DEVELOPMENT/pmap.o'
SOURCE_PIN = 'ca27968dd1806a23eafa80c8f815742729ea14adeab5e63c8ef7ba670594c770'
RECIPE_PIN = 'f8094abdde8f8c29217d103711caba3ab2a0a39fc0cf3b14e7c5def688065d19'


def mapped(data):
    require(ram.sha(data) == SOURCE_PIN, 'unknown plus37 pmap')
    text = data.decode()
    for val, clause in [('start', EARLY), ('pa', PAGE)]:
        old = f'is_dram_addr({val}) || ({val} >= 0xb0000000ULL && {val} < 0xb8000000ULL)'
        require(text.count(old) == 1, 'ambiguous normal NC selector')
        text = text.replace(old, old+' || '+clause)
    return text.encode()


def driver(data):
    key = b'opd_dma_va = ml_io_map(OPD_DMA_PHYS_BASE, OPD_DMA_PHYS_SIZE);'
    require(all(data.count(line) == 1 for line in (
        key, b'#define OPD_DMA_PHYS_BASE     0x82900000UL\n', b'#define OPD_DMA_PHYS_SIZE     0x20000UL\n',
        b'opd_ufshc = ml_io_map(OPD_UFSHC_PHYS, OPD_UFSHC_SIZE);',
        b'opd_guard_va = ml_io_map(0x82921000UL, 0x1000UL);'))
        and b'ml_io_map_wcomb(' not in data, 'unexpected DMA scratch')
    return data.replace(key, key.replace(b'ml_io_map(', b'ml_io_map_wcomb('))


def _abi(folder, path):
    listing, _ = ram._run(folder, [ram.BIN/'nm', '-m', path])
    return sorted(('(undefined)' in line, line.split()[-1])
                  for line in listing.splitlines() if ' external ' in line)


def _text(folder, path):
    # Ignore the input filename, but retain the complete disassembly.
    text, _ = ram._run(folder, [ram.BIN/'llvm-objdump', '--disassemble', path])
    header = 'Disassembly of section __TEXT,__text:'
    require(text.count(header) == 1, 'missing pmap text')
    return text.split(header)[1]


def compile_pmap(tree, work):
    source = ram._read(tree/SOURCE)
    changed = mapped(source)
    recipe = ram._read(tree/OBJECT.with_suffix('.o.json')).replace(os.fsencode(tree), b'TREE')
    require(ram.sha(recipe) == RECIPE_PIN, 'unknown plus37 pmap recipe')
    record = json.loads(recipe.decode().strip().removesuffix(','))
    args = record['arguments']
    require(record['file'] == 'TREE/'+str(SOURCE) and record['output'] == OBJECT.name
            and record['directory'] == 'TREE/'+str(OBJECT.parent) and args.count('.') == 1
            and args[:6] == [str(ram.BIN/'clang'), '-xc', record['file'], '-o', OBJECT.name, '-c'],
            'unexpected pmap build')
    args[args.index('.')] = record['directory']
    args = [a.replace('TREE/', str(tree)+'/') for a in args] + ['-iquote', str(tree/SOURCE.parent)]
    for name, data in (('control', source), ('mapped', changed)):
        folder = work/name
        folder.mkdir(mode=0o700)
        (folder/SOURCE.name).write_bytes(data)
        # Keep __FILE__ and include resolution identical without touching XNU.
        overlay = dict(version=0, roots=[{'type':'file', 'name':str(tree/SOURCE),
                                         'external-contents':str(folder/SOURCE.name)}])
        overlay['use-external-names'] = False
        (folder/'vfs.json').write_text(json.dumps(overlay))
        _, diag = ram._run(folder, args+['-ivfsoverlay', str(folder/'vfs.json')])
        path = folder/OBJECT.name
        code = ram._read(path)
        require(code.startswith(ram.ARM64E) and ram._read(folder/SOURCE.name) == data, 'pmap input drift')
        abi = _abi(folder, path)
        text = _text(folder, path)
        if name == 'control':
            require(abi == _abi(folder, tree/OBJECT) and text == _text(folder, tree/OBJECT),
                    'pmap control differs from reference')
            control = abi, diag, text
        else:
            require(control[:2] == (abi, diag) and control[2] != text, 'unexpected pmap result')
    return ram.sha(code)
