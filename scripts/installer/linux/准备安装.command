#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
set -eu
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null || ! python3 -B -c 'import sys; sys.exit(sys.version_info < (3,11))'; then
    printf '%s\n' '需要 Python 3.11 或更新版本。请先查看本目录的 README.md。'
    exit 1
fi
if [ ! -f "${UNIXNU_ROOT:-../../../../UniXNU}/scripts/dual_sys/gpt.py" ]; then
    printf '%s\n' '请将配套的 UniXNU 源码放在板级仓库旁边，详见本目录的 README.md。'
    exit 1
fi
exec python3 -B install.py --guided
