#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
if [[ $# != 1 || -z "$1" ]]; then
    echo 'Usage: render.sh OUTPUT_DIRECTORY' >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "$1"
out=$(cd "$1" && pwd -P)
if [[ "$out" == "$here" || "$out" == "$here/"* ]]; then
    echo 'Choose an output directory outside the source directory.' >&2
    exit 2
fi
for tool in swiftc magick gzip; do command -v "$tool" >/dev/null; done
tmp=$(mktemp -d "$out/.render.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
swiftc "$here/Artwork.swift" -o "$tmp/render"
"$tmp/render" "$out/menu.png"
magick "$out/menu.png" -strip -alpha off -type TrueColor -depth 8 "BMP3:$out/menu.bmp"
magick "$out/menu.bmp" -resize 1100x "$out/preview.png"
printf 'Compressed BMP size in bytes '
gzip -nc9 "$out/menu.bmp" | wc -c
