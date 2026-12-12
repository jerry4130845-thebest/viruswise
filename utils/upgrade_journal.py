"""Single-transaction disk journal for upgrade orchestration.

Only for an independently verified, access-controlled, non-reparse workspace.
The caller must pin that workspace and hold the deployment lock during file
moves. This adapter neither verifies deployment trust nor launches anything.
"""
import json
from dataclasses import replace
from pathlib import Path
import sqlite3

from utils.upgrade_layout import LayoutError, replacement_steps
from utils.upgrade_transaction import Record

_NAME = 'upgrade.sqlite3'
_PHASES = {'applying', 'committed', 'rolled_back', 'restart_claimed'}
_NEXT = {'applying': {'committed', 'rolled_back'}, 'committed': {'restart_claimed'}}


def _encode(record):
    if (not isinstance(record, Record) or not isinstance(record.transaction_id, str)
            or not record.transaction_id or len(record.transaction_id) > 128
            or record.phase not in _PHASES or type(record.old) is not tuple or type(record.new) is not tuple):
        raise LayoutError('Invalid journal record')
    replacement_steps(*record.maps())
    text = json.dumps([record.transaction_id, record.old, record.new, record.phase], ensure_ascii=True)
    if len(text) > 16384:
        raise LayoutError('Oversized journal record')
    return text


def _decode(text):
    try:
        if not isinstance(text, str) or len(text) > 16384:
            raise ValueError
        ident, old, new, phase = json.loads(text)
        if not isinstance(old, list) or not isinstance(new, list):
            raise ValueError
        record = Record(ident, tuple(old), tuple(new), phase)
        _encode(record)
        return record
    except (TypeError, ValueError, RecursionError) as error:
        raise LayoutError('Unreadable upgrade journal') from error


class DiskJournal:
    def __init__(self, workspace: Path):
        self._database = Path(workspace) / _NAME

    def _connect(self):
        connection = sqlite3.connect(self._database, timeout=2, isolation_level=None)
        try:
            if connection.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
                raise LayoutError('Rollback journal unavailable')
            connection.execute('PRAGMA synchronous=EXTRA')
            connection.execute('CREATE TABLE IF NOT EXISTS upgrade (slot INTEGER PRIMARY KEY CHECK (slot=1), record TEXT NOT NULL)')
            return connection
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _read(connection):
        row = connection.execute('SELECT record FROM upgrade WHERE slot=1').fetchone()
        return _decode(row[0]) if row else None

    def read(self):
        connection = self._connect()
        try:
            return self._read(connection)
        finally:
            connection.close()

    def transition(self, expected, next_record):
        encoded = _encode(next_record)
        if expected is None:
            authorized = next_record.phase == 'applying'
        else:
            _encode(expected)
            authorized = (next_record.phase in _NEXT.get(expected.phase, ())
                          and replace(expected, phase=next_record.phase) == next_record)
        if not authorized:
            raise LayoutError('Forbidden journal transition')
        connection = self._connect()
        try:
            connection.execute('BEGIN IMMEDIATE')
            if self._read(connection) != expected:
                connection.rollback()
                return False
            connection.execute('INSERT OR REPLACE INTO upgrade (slot, record) VALUES (1, ?)', (encoded,))
            connection.commit()
            return True
        finally:
            connection.close()
