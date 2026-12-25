"""Encrypted submission evidence, isolated from delivery history and diagnostic logs."""
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4
import argparse
import getpass
import json
import os
import re
import sqlite3
import sys

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from response_store import WRAP, seal_evidence

PASSWORDS = PasswordHasher()
REVIEW_SECONDS = 300
CONFIRM_SECONDS = 45


def utc():
    return datetime.now(UTC).isoformat(timespec='milliseconds')


def private_file(path, data=None):
    if data is not None:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as file:
                file.write(data)
    if (path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid()
            or path.stat().st_mode & 0o077):
        raise PermissionError('unsafe_audit_file')


class AuditStore:
    def __init__(self, state):
        state = Path(state)
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        if state.is_symlink() or state.stat().st_mode & 0o077 or state.stat().st_uid != os.getuid():
            raise PermissionError('unsafe_audit_directory')
        self.path = state / 'audit.sqlite3'
        # Only approved graph inputs use the unattended engine key.
        key = state / 'history.key'
        private_file(key, None if self.path.exists() else Fernet.generate_key())
        self.cipher = Fernet(key.read_bytes())
        private_file(self.path, b'')
        with self.db() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS administrator (
                    id INTEGER PRIMARY KEY CHECK (id=1), username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL, revision TEXT NOT NULL,
                    public_key BLOB NOT NULL, private_key BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS device (
                    id INTEGER PRIMARY KEY CHECK (id=1), device_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL, assignee TEXT NOT NULL, department TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS submissions (
                    request_id TEXT PRIMARY KEY, received_at TEXT NOT NULL, decided_at TEXT,
                    device_id TEXT NOT NULL, principal_id TEXT NOT NULL, assignee TEXT NOT NULL,
                    department TEXT NOT NULL, action TEXT NOT NULL, reason_code TEXT NOT NULL,
                    attachment_count INTEGER NOT NULL, original BLOB NOT NULL
                );
                CREATE INDEX IF NOT EXISTS submissions_time ON submissions(received_at);
                CREATE TABLE IF NOT EXISTS responses (
                    request_id TEXT PRIMARY KEY REFERENCES submissions(request_id) ON DELETE CASCADE,
                    received_at TEXT NOT NULL, body BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hold_reviews (
                    request_id TEXT PRIMARY KEY REFERENCES submissions(request_id),
                    initial_reason TEXT NOT NULL, expires_at TEXT NOT NULL,
                    status TEXT NOT NULL, actor TEXT, decided_at TEXT, reason TEXT,
                    revision TEXT, claimed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS review_expiry ON hold_reviews(status,expires_at);
                CREATE TABLE IF NOT EXISTS admin_events (
                    id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL,
                    event TEXT NOT NULL, request_id TEXT, reason TEXT
                );
            ''')
            db.execute("INSERT OR IGNORE INTO device VALUES(1,?,?,?,?)",
                       ('PC-' + uuid4().hex[:12].upper(), str(uuid4()), '미배정', '미등록'))
            self.device = dict(db.execute('SELECT device_id,principal_id,assignee,department FROM device').fetchone())

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.path, timeout=3)) as db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys=ON')
            with db:
                yield db

    @staticmethod
    def event(db, actor, event, rid=None, reason=None):
        db.execute('INSERT INTO admin_events(at,actor,event,request_id,reason) VALUES(?,?,?,?,?)',
                   (utc(), actor, event, rid, reason))

    def account(self):
        with self.db() as db:
            return db.execute('SELECT username,revision FROM administrator').fetchone()

    def authenticate(self, user, password):
        with self.db() as db:
            row = db.execute('SELECT * FROM administrator').fetchone()
        if row is None:
            return None
        try:
            success = PASSWORDS.verify(row['password_hash'], password) and user == row['username']
        except VerificationError:
            success = False
        with self.db() as db:
            self.event(db, row['username'] if success else 'unknown', 'login' if success else 'login_failed')
        if success:
            key = serialization.load_pem_private_key(row['private_key'], password.encode())
            return row['revision'], key
        return None

    def configure(self, user, password, previous=None):
        if not re.fullmatch(r'[\w.@-]{2,64}', user) or not 12 <= len(password) <= 256 or not password.strip():
            raise ValueError('계정은 2~64자, 비밀번호는 12~256자로 입력하세요.')
        password_hash = PASSWORDS.hash(password)
        revision, key = previous or (None, None)
        if key is None:
            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.BestAvailableEncryption(password.encode()))
        public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT revision FROM administrator').fetchone()
            if (row['revision'] if row else None) != revision:
                raise ValueError('관리자 인증이 필요합니다.')
            db.execute('INSERT OR REPLACE INTO administrator VALUES(1,?,?,?,?,?)',
                       (user, password_hash, uuid4().hex, public, private))
            self.event(db, user, 'account_changed' if previous else 'account_created')

    def assign(self, name, department, revision):
        if not all(1 <= len(s.strip()) <= 64 and s.isprintable() for s in (name, department)):
            raise ValueError('배정자와 부서는 1~64자로 입력하세요.')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            actor = db.execute('SELECT username FROM administrator WHERE revision=?', (revision,)).fetchone()
            if not actor:
                raise ValueError('관리자 인증이 필요합니다.')
            db.execute('UPDATE device SET assignee=?,department=?,principal_id=? WHERE assignee!=? OR department!=?',
                       (name, department, str(uuid4()), name, department))
            self.device = dict(db.execute('SELECT device_id,principal_id,assignee,department FROM device').fetchone())
            self.event(db, actor[0], 'device_assigned')

    def _encrypt(self, rid, prompt, files):
        # The decision process can seal evidence, but cannot open it with history.key.
        with self.db() as db:
            account = db.execute('SELECT public_key FROM administrator').fetchone()
        if not account:
            raise ValueError('dashboard_admin_required')
        return seal_evidence(account[0], {'request_id':rid,'prompt':prompt,'files':files})

    def begin(self, prompt, files):
        rid = str(uuid4())
        token = self._encrypt(rid, prompt, files)
        d = self.device
        with self.db() as db:
            db.execute("""INSERT INTO submissions VALUES (?,?,NULL,?,?,?,?,'PENDING','analysis_pending',?,?)""",
                       (rid, utc(), d['device_id'], d['principal_id'], d['assignee'], d['department'], len(files), token))
        return rid

    def finish(self, rid, result, prompt, files, *, wait=False):
        token = self._encrypt(rid, prompt, files)
        with self.db() as db:
            saved = db.execute("""UPDATE submissions SET decided_at=?,action=?,reason_code=?,original=?
                                  WHERE request_id=? AND action='PENDING'""",
                               (utc(), result['action'], result['reason_code'], token, rid))
            if saved.rowcount != 1:
                raise ValueError('audit_request_missing')
            if wait:
                if result['action'] != 'HOLD' or result.get('may_submit'):
                    raise ValueError('invalid_review')
                expires = (datetime.now(UTC) + timedelta(seconds=REVIEW_SECONDS)).isoformat(timespec='milliseconds')
                db.execute("""INSERT INTO hold_reviews(request_id,initial_reason,expires_at,status)
                              VALUES(?,?,?,'WAITING')""", (rid, result['reason_code'], expires))
                return expires

    def decide_review(self, rid, actor, revision, decision, reason):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            now = utc()
            if not db.execute('SELECT 1 FROM administrator WHERE username=? AND revision=?',
                              (actor, revision)).fetchone():
                raise PermissionError('session_changed')
            status = {'APPROVE':'APPROVED', 'REJECT':'REJECTED'}[decision]
            expires = (datetime.now(UTC) + timedelta(seconds=CONFIRM_SECONDS)).isoformat(timespec='milliseconds')
            updated = db.execute("""UPDATE hold_reviews SET status=?,actor=?,decided_at=?,reason=?,revision=?,
                expires_at=CASE WHEN ?='APPROVED' THEN ? ELSE expires_at END
                WHERE request_id=? AND status='WAITING' AND expires_at>?
                AND EXISTS (SELECT 1 FROM submissions s JOIN device d ON s.principal_id=d.principal_id
                            WHERE s.request_id=? AND s.action='HOLD')""",
                (status, actor, now, reason, revision, status, expires, rid, now, rid))
            if updated.rowcount != 1:
                return False
            if status == 'REJECTED':
                db.execute("""UPDATE submissions SET action='BLOCK',reason_code='admin_rejected',decided_at=?
                              WHERE request_id=?""", (now, rid))
            self.event(db, actor, 'review_' + status.lower(), rid, reason)
            return True

    def start_confirmation(self, rid):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            expires = (datetime.now(UTC) + timedelta(seconds=CONFIRM_SECONDS)).isoformat(timespec='milliseconds')
            updated = db.execute("""UPDATE hold_reviews SET expires_at=? WHERE request_id=?
                AND status='APPROVED' AND claimed_at IS NULL AND expires_at>?
                AND revision=(SELECT revision FROM administrator WHERE id=1)""", (expires, rid, utc()))
            if updated.rowcount != 1:
                raise ValueError('review_context_changed')
            return expires

    def cancel_review(self, rid):
        with self.db() as db:
            db.execute("""UPDATE hold_reviews SET status='CANCELLED'
                          WHERE request_id=? AND status IN ('WAITING','APPROVED') AND claimed_at IS NULL""", (rid,))

    def reviews(self, rid=None):
        with self.db() as db:
            now = utc()
            if db.execute("""SELECT 1 FROM hold_reviews WHERE status IN ('WAITING','APPROVED')
                             AND claimed_at IS NULL AND expires_at<=? LIMIT 1""", (now,)).fetchone():
                db.execute("""UPDATE hold_reviews SET status='EXPIRED'
                              WHERE status IN ('WAITING','APPROVED') AND claimed_at IS NULL AND expires_at<=?""",
                           (now,))
            sql = 'SELECT request_id,status,initial_reason,expires_at,actor,decided_at'
            sql += ',reason FROM hold_reviews WHERE request_id=?' if rid else ' FROM hold_reviews'
            return {r['request_id']:dict(r) for r in db.execute(sql, (rid,) if rid else ())}

    def recover_interrupted(self):
        with self.db() as db:
            # The immutable draft and the protected browser connection live only in the current process.
            db.execute("""UPDATE hold_reviews SET status='CANCELLED'
                          WHERE status IN ('WAITING','APPROVED') AND claimed_at IS NULL""")
            db.execute("""UPDATE submissions SET decided_at=?,action='HOLD',reason_code='analysis_interrupted'
                          WHERE action='PENDING'""", (utc(),))

    def rows(self, rid=None):
        sql = '''SELECT request_id,received_at,decided_at,device_id,principal_id,assignee,department,
                        action,reason_code,attachment_count FROM submissions'''
        with self.db() as db:
            rows = db.execute(sql + (' WHERE request_id=?' if rid else ''), (rid,) if rid else ())
            return [dict(r) for r in rows]

    def reveal(self, rid, actor, reason, credentials, *, response=False):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            revision, private = credentials
            if not db.execute('SELECT 1 FROM administrator WHERE username=? AND revision=?',(actor,revision)).fetchone():
                raise PermissionError('session_changed')
            sql = ('SELECT body FROM responses WHERE request_id=?' if response else
                   'SELECT original FROM submissions WHERE request_id=?')
            row = db.execute(sql, (rid,)).fetchone()
            if not row:
                return None
            n = private.key_size // 8
            token = row[0]
            if not isinstance(token, bytes) or len(token) <= n:
                raise ValueError('invalid_audit_evidence')
            key = private.decrypt(token[:n], WRAP)
            evidence = json.loads(Fernet(key).decrypt(token[n:]))
            fields = {'request_id', 'text'} if response else {'request_id', 'prompt', 'files'}
            if not isinstance(evidence, dict) or set(evidence) != fields or evidence['request_id'] != rid:
                raise ValueError('audit_evidence_mismatch')
            self.event(db, actor, 'read_response' if response else 'read_original', rid, reason)
        return evidence


def configure_cli():
    parser = argparse.ArgumentParser()
    parser.add_argument('state', type=Path)
    parser.add_argument('mode', choices=['dashboard-admin', 'register-pc'])
    parser.add_argument('--user')
    parser.add_argument('--name')
    parser.add_argument('--department')
    args = parser.parse_args()
    if not sys.stdin.isatty():
        raise ValueError('WSL 터미널에서 명령을 실행하세요.')
    store = AuditStore(args.state)
    account = store.account()
    revision = None
    if account:
        revision = store.authenticate(account['username'], getpass.getpass('현재 대시보드 관리자 비밀번호: '))
        if not revision:
            raise ValueError('관리자 비밀번호를 확인하세요.')
    if args.mode == 'dashboard-admin':
        password = getpass.getpass('새 대시보드 비밀번호 (12자 이상): ')
        if password != getpass.getpass('새 비밀번호 확인: '):
            raise ValueError('입력한 비밀번호가 다릅니다.')
        store.configure(args.user, password, revision)
        print('대시보드 관리자 계정을 저장했습니다.')
    else:
        if not account:
            raise ValueError('먼저 dashboard-admin 명령으로 계정을 등록하세요.')
        store.assign(args.name, args.department, revision[0])
        print('PC 등록 완료', store.device['device_id'], store.device['department'], store.device['assignee'])


if __name__ == '__main__':
    try:
        configure_cli()
    except (ValueError, PermissionError) as exc:
        sys.exit(str(exc))
