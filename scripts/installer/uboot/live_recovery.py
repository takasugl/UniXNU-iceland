# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Require independent native replay before staging or returning journal bytes.

The trusted audit(source, batches) must authenticate the immutable base and
replay every ordered Data/VM operation, raising on any rejection. Its only
successful result is the final integer XID (the base XID for empty history).
Checking that integer cannot authenticate the callback or its dependencies.

These offline functions grant no device, mount or installation authority.
Serialize writers and protect the external head as described in live_journal.
"""
import live_journal as journal


def _replay(directory, source, head, audit, extra=None):
    if not callable(audit):
        raise ValueError('trusted replay callback required')
    # Retain the shared directory lock and the verified inode identities
    # during native replay. Never pass paths or mutable buffers to the audit.
    with journal._private(directory, False) as fd:
        batches, count, stamps = journal._chain(fd, source, head, replay=True)
        expected = head.xid
        if extra is not None:
            role, records = extra
            if type(role) is not str or role not in journal._ROLES or head.sequence >= journal.MAX_BATCHES:
                raise ValueError('unsupported volume or sequence limit')
            expected = journal._checkpoint(source, head.xid, records)
            if count + len(records)//journal.RECORD > journal.MAX_TOTAL:
                raise ValueError('journal history limit')
            batches += (extra,)
        journal._stable(fd, stamps)
        actual = audit(source, batches)
        if type(actual) is not int or actual != expected:
            raise ValueError('native replay differs from expected final checkpoint')
        journal._stable(fd, stamps)
        return batches


def commit_verified(directory, source, head, role, records, *, audit, progress=None) -> journal.Head:
    """Return a candidate only. The caller must separately adopt it against head."""
    if progress is not None and not callable(progress):
        raise ValueError('invalid progress callback')
    _replay(directory, source, head, audit, (role, records))
    # commit reopens this exact parent under an exclusive lock. Its full
    # readback compares the chain against the digest computed from the same
    # immutable header, role and record bytes. No second native replay needed.
    return journal.commit(directory, source, head, role, records, progress=progress)


def recover_verified(directory, source, head, *, audit) -> tuple:
    """Recheck the externally selected chain, including the empty base case."""
    return _replay(directory, source, head, audit)
