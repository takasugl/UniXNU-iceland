#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""macOS only. Render and test all four states in a new directory outside Git."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    output = parser.parse_args().directory.resolve()
    if HERE in output.parents or any((d / '.git').exists() for d in output.parents):
        parser.error('choose a new directory outside the source tree')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        exe = Path(tmp) / 'render'
        subprocess.run(['swiftc', HERE / 'Artwork.swift', '-o', exe], check=True)
        subprocess.run([exe, output / 'menu.png'], check=True)
        subprocess.run(['magick', output / 'menu.png', '-strip', '-alpha', 'off', '-type',
                        'TrueColor', '-depth', '8', 'BMP3:' + str(output / 'menu.bmp')], check=True)
    subprocess.run([sys.executable, '-B', HERE / 'test-art.py', output], check=True)


if __name__ == '__main__':
    main()
