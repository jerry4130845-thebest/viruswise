"""File placement rules for a future installer transaction.

Pure model: no filesystem or privilege decisions. Callers must independently
verify and pin object identities and hold the installer lock for every move.
"""
from dataclasses import dataclass
from collections.abc import Mapping

PROGRAM_ITEMS = ('VirusWise.exe', 'VirusWiseLauncher.exe', '_internal')
AREAS = ('installation', 'stage', 'backup')
Slot = tuple[str, str]


class LayoutError(ValueError):
    """Cannot reconcile the observed layout with this transaction."""


@dataclass(frozen=True)
class Move:
    source: Slot
    destination: Slot
    identity: str

    def inverse(self):
        return Move(self.destination, self.source, self.identity)


def _validate_identity_map(entries: Mapping[str, str]) -> None:
    if set(entries) != set(PROGRAM_ITEMS) or any(not isinstance(x, str) or not x for x in entries.values()):
        raise LayoutError('Expected an identity for each managed program item')


def _initial(old: Mapping[str, str], new: Mapping[str, str]) -> dict[Slot, str]:
    _validate_identity_map(old)
    _validate_identity_map(new)
    if len(set((*old.values(), *new.values()))) != 2 * len(PROGRAM_ITEMS):
        raise LayoutError('Program object identities must be distinct, including staged copies')
    return {(area, name): identities[name] for area, identities in (('installation', old), ('stage', new))
            for name in PROGRAM_ITEMS}


def replacement_steps(old: Mapping[str, str], new: Mapping[str, str]) -> tuple[Move, ...]:
    _initial(old, new)
    # The main EXE is removed first and becomes visible last.
    return tuple(Move(('installation', name), ('backup', name), old[name]) for name in PROGRAM_ITEMS) + tuple(
        Move(('stage', name), ('installation', name), new[name]) for name in reversed(PROGRAM_ITEMS))


def recovery_steps(old: Mapping[str, str], new: Mapping[str, str], observed: Mapping[Slot, str],
                   *, committed: bool) -> tuple[Move, ...]:
    """Return inverse moves for a verified prefix; unknown layouts never move anything.

    Supply an observation of all managed slots before cleanup, including any
    unexpected occupants. An omitted slot must have been verified absent.
    """
    if type(committed) is not bool:
        raise LayoutError('Commit state has not been resolved')
    steps = replacement_steps(old, new)
    current = _initial(old, new)
    if any(not isinstance(slot, tuple) or len(slot) != 2 or slot[0] not in AREAS
           or slot[1] not in PROGRAM_ITEMS for slot in observed):
        raise LayoutError('Unexpected managed slot')
    for done in range(len(steps) + 1):
        if observed == current:
            if committed and done != len(steps):
                raise LayoutError('Committed transaction does not have a complete new layout')
            return () if committed else tuple(move.inverse() for move in reversed(steps[:done]))
        if done < len(steps):
            move = steps[done]
            current[move.destination] = current.pop(move.source)
    raise LayoutError('Observed files do not match any transaction boundary')
