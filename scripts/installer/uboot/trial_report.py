# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Numeric timing summary of one paired diagnostic capture. No console export."""
import re

from trial_log import REASONS, latest, require


STAMP = re.compile(rb'\[trial\] ms=(\d{1,20}) event=(\d{1,2}) GiB=(\d{1,10}) '
                   rb'command_ms=(\d{1,20}) copy_ms=(\d{1,20})')
DATA = re.compile(rb'EARLY_PANIC[^\n]*?RAM Data setup failed: (\d{1,5}) stage=([0-6])\b')


def summarize(capture, token):
    """Intervals are (from, to, elapsed ms, storage command ms, copy ms).

    Gaps include concurrent work, so do not attribute the difference to
    idle time. A wrapped ring may lack the start of the storage timeline.
    """
    record = latest(capture, token)
    rows = []
    intervals = []
    for line in record.text.splitlines():
        if not line.startswith(b'[trial]'):
            continue
        stamp = STAMP.fullmatch(line)
        require(stamp, 'malformed trial timestamp')
        ms, event, gib, cmd, copy = map(int, stamp.groups())
        require(0 < event < len(REASONS) and cmd + copy <= ms + 1, 'invalid counters')
        if rows:
            t, prev, g, c, b = rows[-1]
            require(ms >= t and gib >= g and cmd >= c and copy >= b, 'counter regression')
            intervals.append((REASONS[prev], REASONS[event], ms-t, cmd-c, copy-b))
        rows.append((ms, event, gib, cmd, copy))
    require(rows and len(rows) <= record.sequence and REASONS[rows[-1][1]] == record.reason,
            'last event mismatch')
    failures = DATA.findall(record.text) if record.reason == 'early panic' else []
    return dict(starts_at_storage=rows[0][1] == 1, last=record.reason, intervals=intervals,
                data_error=tuple(map(int, failures[0])) if len(failures) == 1 else None,
                desktop_confirmed=False)
