"""Offline upgrade orchestration; no installer, filesystem or process adapter.

The eventual adapter must pin a protected deployment/transaction directory,
verify object identities, and hold the exclusive installation lock. Journal
writes must be durable compare-and-set operations; never emulate them with
an unlocked read followed by a write.
"""
from dataclasses import dataclass, replace
from typing import Literal, Protocol

from utils.upgrade_layout import LayoutError, Move, PROGRAM_ITEMS, Slot, recovery_steps, replacement_steps

Phase = Literal['applying', 'committed', 'rolled_back', 'restart_claimed']


@dataclass(frozen=True)
class Record:
    transaction_id: str
    old: tuple[str, ...]
    new: tuple[str, ...]
    phase: Phase

    def maps(self):
        if len(self.old) != len(PROGRAM_ITEMS) or len(self.new) != len(PROGRAM_ITEMS):
            raise LayoutError('Invalid program identity record')
        return dict(zip(PROGRAM_ITEMS, self.old)), dict(zip(PROGRAM_ITEMS, self.new))


class Journal(Protocol):
    def read(self) -> Record | None: ...

    def transition(self, expected: Record | None, next_record: Record) -> bool:
        """Durably record next_record if the current record equals expected."""
        ...


class ProgramFiles(Protocol):
    def observe(self) -> dict[Slot, str]: ...

    def move(self, operation: Move) -> None:
        """Check pinned source identity and absent destination, then rename."""
        ...


def _transition(journal: Journal, expected: Record | None, target: Record) -> None:
    if not journal.transition(expected, target):
        raise LayoutError('Transaction record changed')


def apply(journal: Journal, files: ProgramFiles, record: Record) -> Record:
    if record.phase != 'applying' or not record.transaction_id:
        raise LayoutError('Invalid new transaction record')
    old, new = record.maps()
    steps = replacement_steps(old, new)
    if recovery_steps(old, new, files.observe(), committed=False):
        raise LayoutError('Replacement did not start from the initial layout')
    _transition(journal, None, record)
    # Do not guess if a write or rename failed after taking effect. Recovery
    # independently reads the journal and observed placement under the lock.
    for operation in steps:
        files.move(operation)
    recovery_steps(old, new, files.observe(), committed=True)
    committed = replace(record, phase='committed')
    _transition(journal, record, committed)
    return committed


def recover(journal: Journal, files: ProgramFiles) -> Record | None:
    record = journal.read()
    if record is None:
        return None
    old, new = record.maps()
    if record.phase in ('committed', 'restart_claimed'):
        recovery_steps(old, new, files.observe(), committed=True)
        return record
    if record.phase not in ('applying', 'rolled_back'):
        raise LayoutError('Unknown journal phase')
    steps = recovery_steps(old, new, files.observe(), committed=False)
    if record.phase == 'rolled_back':
        if steps:
            raise LayoutError('Recorded rollback does not match the files')
        return record
    for operation in steps:
        files.move(operation)
    if recovery_steps(old, new, files.observe(), committed=False):
        raise LayoutError('Rollback did not restore the initial layout')
    rolled_back = replace(record, phase='rolled_back')
    _transition(journal, record, rolled_back)
    return rolled_back


def claim_restart(journal: Journal, committed: Record, *, verified_handoff: bool,
                  lock_released: bool, reboot_pending: bool) -> bool:
    """Consume permission for at most one attempt; does not launch anything.

    These inputs must come from a trusted broker after commit, validated file
    state and lock release. They are not caller-supplied CLI flags.
    """
    if (committed.phase != 'committed' or verified_handoff is not True
            or lock_released is not True or reboot_pending is not False):
        return False
    return journal.transition(committed, replace(committed, phase='restart_claimed'))
