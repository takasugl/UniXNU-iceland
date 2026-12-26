# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Bounded, read-only reports for the Iceland maintenance USB interface.

Page offsets are relative to the 512 MiB maintenance area. Ranges are
inclusive. Magic names are hints only. Even a valid deployment proof
does not establish ownership, authorize any writes, or verify the payload.
"""
import re
import struct

import iceland_center as center
import iceland_wifi as wifi

_CHUNK = 4 << 20
_MAX_RANGES = 8
_HEADS = ('ICEMNT02', 'ICESEL02', 'SHNGDATA', 'SHNGROOT')
_MODULES = ('qrtr', 'rfkill', 'pwrseq_qcom_wcn', 'pci_pwrctrl_pwrseq', 'mhi',
            'qrtr_mhi', 'cfg80211', 'mac80211', 'ath12k', 'ath12k_wifi7')


def _kind(page):
    if page == center.ZERO:
        return 'ZERO'
    for name in _HEADS:
        if page.startswith(name.encode('ascii')):
            return name
    return 'UNKNOWN'


def _proof_valid(store, page):
    # Same envelope and pinned-key verification as Store._owner, using the
    # page already in hand. OpenSSL's temporary files are in RAM on the pad.
    try:
        length = struct.unpack_from('<I', page)[0]
        if not 0 < length <= 3000 or center.pack(page[:68 + length]) != page:
            return False
        center.proof(page[68:68 + length], page[4:68], store.public_key)
        return True
    except Exception:
        # File paths, payload fragments and signature errors stay local.
        return False


def storage(store):
    """Read the reserved tail exactly once. A short read invalidates the whole report."""
    size, page_size = center.REGION, center.BLOCK
    if size != 512 << 20 or page_size != 4096 or not 0 <= center.PROOF <= _CHUNK - page_size:
        raise ValueError('unsupported maintenance layout')
    ranges = []
    first = last = None
    count = 0
    truncated = False
    empty = bytes(_CHUNK)
    for offset in range(0, size, _CHUNK):
        try:
            chunk = store.read(offset, _CHUNK)
        except Exception:
            raise ValueError('maintenance read failed') from None
        if type(chunk) is not bytes or len(chunk) != _CHUNK:
            raise ValueError('incomplete maintenance read')
        if offset == 0:
            head, selector1, selector2, ticket = (
                _kind(chunk[p:p + page_size]) for p in range(0, 4 * page_size, page_size)
            )
            proof_valid = _proof_valid(store, chunk[center.PROOF:center.PROOF + page_size])
        if chunk == empty:
            continue
        for pos in range(0, _CHUNK, page_size):
            if chunk[pos:pos + page_size] == center.ZERO:
                continue
            index = (offset + pos) // page_size
            count += 1
            if first is None:
                first = index
            if not truncated:
                if last is not None and index == last + 1:
                    ranges[-1][1] = index
                elif len(ranges) < _MAX_RANGES:
                    ranges.append([index, index])
                else:
                    truncated = True
            last = index
    return dict(region_bytes=size, page_bytes=page_size, nonzero_pages=count,
                first_page=first, last_page=last, ranges=ranges, ranges_truncated=truncated,
                head=head, selector1=selector1, selector2=selector2, ticket=ticket,
                proof_valid=proof_valid)


def wireless():
    """Report only fixed module flags and a coarse driver stage. Never scan or join."""
    modules = dict.fromkeys(_MODULES, False)
    found = False
    code = 'W07'
    try:
        for name in _MODULES:
            modules[name] = (wifi._SYS / 'module' / name).is_dir()
        count = sum(1 for p in (wifi._SYS / 'class/net').iterdir()
                    if re.fullmatch(r'wl[a-zA-Z0-9_.-]{1,13}', p.name) and (p / 'phy80211').exists())
        found = count > 0
        if count == 1:
            code = 'W00'
        elif not found:
            # Never return free-form text, including future driver messages.
            match = re.match(r'^(W0[1-7])(?: |$)', wifi._not_ready())
            if match:
                code = match[1]
    except OSError:
        pass
    return dict(code=code, modules=modules, interface_found=found)
