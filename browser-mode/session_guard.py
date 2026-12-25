"""Per-demo health and incident state. No chat, profile name or browser URLs."""
import math
import os
import re
from pathlib import Path
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone

GUARD_ID = 'cdpacapbmfgicobaeibphkdjabkgmmob'
NATIVE_PORT = 28885
BACKEND_PORT = 28884
ALERT_SECONDS = 5
# A silent connection must lose authorization by the alert deadline.
LEASE_SECONDS = ALERT_SECONDS
PAUSE_SECONDS = 180
PROBE_HOST = 'n2sf-guard.invalid'
LEASE_FILE = 'protection.lease'
CHANNEL_FILE = 'native.token'
DATABASE = 'protection.sqlite3'


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def active_lease(state):
    """Fail closed if the decision process has stopped renewing this generation."""
    try:
        key, expiry = (Path(state) / LEASE_FILE).read_text('ascii').split()
        if re.fullmatch('[a-f0-9]{64}', key) and 0 < float(expiry) - time.monotonic() <= LEASE_SECONDS:
            return key
    except (OSError, ValueError):
        pass
    return None


def read_incidents(state):
    path = Path(state) / DATABASE
    if not path.is_file():
        return {'active': None, 'recent': []}
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        db.row_factory = sqlite3.Row
        rows = [dict(row) for row in db.execute('SELECT * FROM incidents ORDER BY id DESC LIMIT 30')]
    return {'active': next((r for r in rows if r['resolved_at'] is None), None), 'recent': rows}


def read_pauses(state):
    path = Path(state) / DATABASE
    if not path.is_file():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pauses'").fetchone():
            return []
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(
            'SELECT started_at,ended_at,end_reason FROM pauses ORDER BY id DESC LIMIT 30')]


class SessionGuard:
    """The proxy has its own watchdog, even after Chrome closes the native host."""

    def __init__(self, state, on_revoke, clock=time.monotonic):
        self.state, self.revoke, self.clock = Path(state), on_revoke, clock
        self.session = secrets.token_hex(16)
        self.started = clock()
        self.lease = self.state / LEASE_FILE
        self.lease.unlink(missing_ok=True)
        self.current = None
        self.pause_until = None
        self.closed = False
        self.last_ready = None
        self.ever_ready = False
        self.loss_at = None
        self.incident = None
        self.db = sqlite3.connect(self.state / DATABASE, timeout=1)
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS incidents(
                 id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, reason_code TEXT NOT NULL,
                 detected_at TEXT NOT NULL, resolved_at TEXT, blocked INTEGER NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS pauses(
                id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, ended_at TEXT, end_reason TEXT)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS admin_changes(
                id INTEGER PRIMARY KEY, requested_at TEXT NOT NULL, operation TEXT NOT NULL, result TEXT NOT NULL)""")
            self.db.execute("UPDATE pauses SET end_reason='interrupted' WHERE end_reason IS NULL")
            row = self.db.execute('SELECT id FROM incidents WHERE resolved_at IS NULL ORDER BY id DESC LIMIT 1').fetchone()
            if row:
                self.incident = row[0]

    def record_change(self, operation, result):
        # The gateway passes only the validated operation and a fixed outcome code.
        with self.db:
            self.db.execute('INSERT INTO admin_changes(requested_at,operation,result) VALUES(?,?,?)',
                            (utc(), operation, result))
            self.db.execute('DELETE FROM admin_changes WHERE id <= (SELECT MAX(id)-30 FROM admin_changes)')

    def alert(self, reason):
        if self.incident is not None:
            return
        with self.db:
            cur = self.db.execute('INSERT INTO incidents(session_id,reason_code,detected_at,blocked) VALUES(?,?,?,1)',
                                  (self.session, reason, utc()))
        self.incident = cur.lastrowid

    def _close_gate(self, reason='disconnected'):
        if self.current is None:
            return
        was_paused = self.paused
        self.current = None
        self.pause_until = None
        try:
            self.lease.unlink(missing_ok=True)
        finally:
            self.revoke()
        if was_paused:
            with self.db:
                self.db.execute('UPDATE pauses SET ended_at=?,end_reason=? WHERE end_reason IS NULL', (utc(),reason))

    def missing(self):
        self.last_ready = None
        self.refresh()

    def heartbeat(self, value):
        if value not in ('ready', 'route_failed'):
            raise ValueError('unexpected_heartbeat')
        if self.closed:
            return None
        # A late heartbeat cannot renew a generation that has already expired.
        self.route_key()
        if value == 'route_failed':
            self.missing()
            self.alert('proxy_route_unverified')
            return None
        self._renew(self.clock())
        self.ever_ready = True
        self.loss_at = None
        if self.incident is not None:
            with self.db:
                self.db.execute('UPDATE incidents SET resolved_at=? WHERE id=?', (utc(), self.incident))
            self.incident = None
        return self.current

    @property
    def paused(self):
        return self.pause_until is not None

    def remaining(self):
        return max(0, math.ceil(self.pause_until - self.clock())) if self.paused else 0

    def _renew(self, seen):
        key = self.current or secrets.token_hex(32)
        # A paused connection has no authorization to analyze or release a prompt.
        if not self.paused:
            tmp = self.lease.with_suffix('.tmp')
            try:
                tmp.write_text(f'{key} {seen + LEASE_SECONDS}', encoding='ascii')
                os.replace(tmp, self.lease)
            except OSError:
                self.last_ready = None
                self._close_gate()
                raise
        self.last_ready = seen
        self.current = key

    def _switch(self, paused):
        # Rotate connections and grants without extending the last verified heartbeat.
        self._close_gate('auto' if self.paused and self.clock() >= self.pause_until else 'manual')
        if paused:
            with self.db:
                self.db.execute('INSERT INTO pauses(started_at) VALUES(?)', (utc(),))
        self.pause_until = self.clock() + PAUSE_SECONDS if paused else None
        self._renew(self.last_ready)

    def set_paused(self, paused):
        if not self.route_key() or self.paused == paused:
            return False
        self._switch(paused)
        return True

    def refresh(self):
        """Only an inspected connection may be used for UI checks or release."""
        key = self.route_key()
        return None if self.paused else key

    def route_key(self):
        if self.closed:
            return None
        now = self.clock()
        if self.last_ready is not None and now - self.last_ready < LEASE_SECONDS:
            if self.paused and now >= self.pause_until:
                self._switch(False)
            return self.current
        self._close_gate()
        if self.ever_ready:
            if self.loss_at is None:
                self.loss_at = self.last_ready if self.last_ready is not None else now
            if now - self.loss_at >= ALERT_SECONDS:
                self.alert('extension_signal_lost')
        elif now - self.started >= 60:
            self.alert('protection_not_ready')
        return None

    def close(self):
        self.closed = True
        try:
            self._close_gate()
        finally:
            self.db.close()
