# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Numeric timing summary of one paired diagnostic capture. No console export."""
import re

from trial_log import REASONS, latest, require


STAMP = re.compile(rb'\[trial\] ms=(\d{1,20}) event=(\d{1,2}) GiB=(\d{1,10}) '
                   rb'command_ms=(\d{1,20}) copy_ms=(\d{1,20})')
POST = re.compile(rb'\[Iceland\] post=(5|30|90) phase=(\d+) errno=(\d+) images=(\d+) mask=(\d+)')
SAMPLES = {46: 5, 47: 30, 48: 90}
DATA = re.compile(rb'EARLY_PANIC[^\n]*?RAM Data setup failed: (\d{1,5}) stage=([0-6])\b')


def summarize(capture, token):
    """Intervals are (from, to, elapsed ms, storage command ms, copy ms).

    Gaps include concurrent work, so do not attribute the difference to
    idle time. A wrapped ring may lack the start of the storage timeline.
    """
    record = latest(capture, token)
    rows = []
    intervals = []
    pending, post = {}, []
    for line in record.text.splitlines():
        observation = POST.fullmatch(line)
        if observation:
            values = tuple(map(int, observation.groups()))
            seconds, phase, error, images, mask = values
            require(seconds not in pending and phase <= 4 and error <= 0xffffffff
                    and images <= 0xffffffff and mask <= 63, 'invalid post-mount observation')
            pending[seconds] = values
        if not line.startswith(b'[trial]'):
            continue
        stamp = STAMP.fullmatch(line)
        require(stamp, 'malformed trial timestamp')
        ms, event, gib, cmd, copy = map(int, stamp.groups())
        require(0 < event < len(REASONS) and cmd + copy <= ms + 1, 'invalid counters')
        # A busy controller may skip a record. Never associate an
        # unmatched print with the next successful sample or with reset.
        if event in SAMPLES and SAMPLES[event] in pending:
            post.append(pending[SAMPLES[event]])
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
                post=post, desktop_confirmed=False)
