#!/usr/bin/env bash
set -euo pipefail

SDK="${MACOS_SDK:-/opt/unixnu-linux/sdks/MacOSX26.1.sdk}"
CLANG="/opt/unixnu-linux/llvm/bin/clang"
LD64="/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STUBS="${UNIXNU_AUDIO_STUBS:-${UNIXNU_OUT:-./build}/audio-hal-macos27/tbd-stubs}"
PKG="${UNIXNU_PKG:-$(cd "$(dirname "$0")/../../package" && pwd)}"
DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="${UNIXNU_OUT:-./build}/pad-audio-build"
mkdir -p "$WORK"

cp "$STUBS/stub_0_libSystem.B.S" "$WORK/sys.S"
cat << 'EOF' >> "$WORK/sys.S"
.globl ___exp10
___exp10: ret
.globl ___sincos_stret
___sincos_stret: ret
.globl _fopen
_fopen: ret
.globl _fread
_fread: ret
.globl _fclose
_fclose: ret
.globl _stat
_stat: ret
.globl _usleep
_usleep: ret
.globl _pthread_create
_pthread_create: ret
.globl _pthread_detach
_pthread_detach: ret
.globl _snprintf
_snprintf: ret
.globl _sscanf
_sscanf: ret
EOF

cp "$STUBS/stub_1_CoreFoundation.S" "$WORK/cf.S"
cat << 'EOF' >> "$WORK/cf.S"
.globl _CFGetTypeID
_CFGetTypeID: ret
.globl _CFStringCreateWithCString
_CFStringCreateWithCString: ret
.globl _CFStringGetCString
_CFStringGetCString: ret
.globl _CFStringGetTypeID
_CFStringGetTypeID: ret
.data
.globl _kCFAllocatorDefault
_kCFAllocatorDefault: .quad 0
EOF

"$CLANG" -target arm64e-apple-macos26.0 -c "$WORK/sys.S" -o "$WORK/sys.o"
"$CLANG" -target arm64e-apple-macos26.0 -c "$WORK/cf.S" -o "$WORK/cf.o"

lld -flavor darwin -arch arm64e -platform_version macos 26.0 26.1 -dylib \
  -install_name /usr/lib/libSystem.B.dylib \
  -compatibility_version 1.0 -current_version 1.0 \
  "$WORK/sys.o" -o "$WORK/libSystem.B.dylib"

lld -flavor darwin -arch arm64e -platform_version macos 26.0 26.1 -dylib \
  -install_name /System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation \
  -compatibility_version 1.0 -current_version 1.0 \
  "$WORK/cf.o" -o "$WORK/CoreFoundation.dylib"

WORK="$WORK" python3 - << 'PY'
import os, struct
from pathlib import Path
for p in (os.path.join(os.environ['WORK'], 'libSystem.B.dylib'),
          os.path.join(os.environ['WORK'], 'CoreFoundation.dylib')):
    b = bytearray(Path(p).read_bytes())
    struct.pack_into('<I', b, 8, 2)  # CPU_SUBTYPE_ARM64E
    Path(p).write_bytes(b)
PY

echo "=== 1. Compiling & Linking ShengAudio_eq (arm64e) ==="
"$CLANG" -target arm64e-apple-macos26.0 \
  -isysroot "$SDK" \
  -I"$PKG" -I"$DIR" \
  -O2 -g0 -Wall -Wextra -Werror \
  -fvisibility=hidden \
  -c "$DIR/ShengAudioPlugIn_eq.c" -o "$WORK/ShengAudioPlugIn_eq.o"

"$LD64" -arch arm64e \
  -platform_version macos 26.0 26.1 \
  -bundle \
  -exported_symbol _ShengAudio_Create \
  "$WORK/ShengAudioPlugIn_eq.o" \
  "$WORK/libSystem.B.dylib" \
  "$WORK/CoreFoundation.dylib" \
  "$STUBS/stub_2_IOKit.dylib" \
  -o "$DIR/ShengAudio_eq"

file "$DIR/ShengAudio_eq"
ls -lh "$DIR/ShengAudio_eq"

echo "=== 2. Building PadAudio.app binary (arm64) ==="
"$CLANG" -x objective-c -fobjc-arc -O2 -Wall -Wextra \
  -target arm64-apple-macos15.0 \
  -isysroot "$SDK" \
  -I"$DIR" \
  -c "$DIR/main.m" -o "$WORK/PadAudio.o"

lld -flavor darwin -arch arm64 \
  -platform_version macos 15.0 26.1 \
  -syslibroot "$SDK" \
  -framework AppKit -framework Foundation -framework CoreAudio -framework CoreFoundation -lobjc -lSystem \
  -adhoc_codesign \
  "$WORK/PadAudio.o" -o "$DIR/PadAudio"

file "$DIR/PadAudio"
ls -lh "$DIR/PadAudio"
