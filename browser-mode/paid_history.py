"""Approved browser bodies, scoped to the PC assignee and one bound conversation."""
import json

from cryptography.fernet import InvalidToken

from audit_store import utc
from integration_dashboard import attach_network
from track_b_bridge import Journal


class UnverifiedHistory(Exception):
    pass


class PaidJournal(Journal):
    def __init__(self, state, audit):
        super().__init__(state / 'integration.sqlite3', cipher=audit.cipher)
        self.audit = audit
        self.principal = audit.device['principal_id']
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS paid_releases (
                id TEXT PRIMARY KEY REFERENCES decisions(id),
                principal TEXT NOT NULL, thread TEXT NOT NULL, sealed BLOB NOT NULL
            )""")
            db.execute('CREATE INDEX IF NOT EXISTS paid_thread ON paid_releases(principal,thread)')

    def history(self, thread, current):
        with self.connect() as db:
            rows = db.execute("""SELECT r.id,d.action,r.sealed FROM paid_releases r
                               JOIN decisions d ON d.id=r.id
                               WHERE r.principal=? AND r.thread=? ORDER BY r.rowid""",
                              (self.principal, thread)).fetchall()
        if (current != thread and (not rows or rows[0][0] != thread)) or (current == thread and rows):
            raise UnverifiedHistory('paid_history_unverified')

        items = [dict(request_id=rid, action=action, network=[]) for rid, action, _ in rows]
        attach_network(self.path.parent, items, conversation_only=True)
        history = []
        for (rid, action, sealed), item in zip(rows, items):
            # A grant or response headers alone are not a completed ChatGPT response.
            terminal = [e for e in item['network'] if e.get('outcome') in (
                'UPSTREAM_RESPONDED', 'UPSTREAM_UNCONFIRMED', 'NOT_FORWARDED')]
            if len(terminal) != 1:
                raise UnverifiedHistory('paid_delivery_pending')
            event = terminal[0]
            if event['outcome'] == 'NOT_FORWARDED':
                continue
            status = event.get('status')
            if event['outcome'] != 'UPSTREAM_RESPONDED' or type(status) is not int:
                raise UnverifiedHistory('paid_delivery_pending')
            if not 200 <= status < 300:
                continue
            try:
                body = json.loads(self.cipher.decrypt(sealed))
                if body['scope'] != [self.principal, thread, rid, action]:
                    raise UnverifiedHistory('paid_history_unverified')
                history.append((rid, body['analysis_id'], body['text']))
            except (InvalidToken, ValueError, TypeError, KeyError) as exc:
                raise UnverifiedHistory('paid_history_unverified') from exc
        return history, len(rows)

    def claim_approval(self, review):
        # Claim the administrator decision and reopen this exact withheld request atomically.
        rid = review.request_id
        with self.connect() as db:
            db.execute('ATTACH DATABASE ? AS audit', (str(self.audit.path),))
            db.execute('BEGIN IMMEDIATE')
            now = utc()
            claimed = db.execute("""UPDATE audit.hold_reviews SET claimed_at=?
                WHERE request_id=? AND status='APPROVED' AND claimed_at IS NULL AND expires_at>?
                AND revision=(SELECT revision FROM audit.administrator WHERE id=1)
                AND initial_reason=?""", (now, rid, now, review.response.reason_code))
            submission = db.execute("""UPDATE audit.submissions SET action='ALLOW',
                reason_code='admin_approved',decided_at=? WHERE request_id=? AND action='HOLD'
                AND principal_id=? AND principal_id=(SELECT principal_id FROM audit.device WHERE id=1)""",
                (now, rid, self.principal))
            opened = db.execute("""UPDATE decisions SET state='AWAITING_RELEASE', action='ALLOW',
                reason='admin_approved' WHERE id=? AND state='UI_WITHHELD' AND action='HOLD' AND reason=?""",
                (rid, review.response.reason_code))
            if (claimed.rowcount, submission.rowcount, opened.rowcount) != (1, 1, 1):
                raise ValueError('review_context_changed')

    def release(self, review):
        rid, thread = review.request_id, review.thread_id
        action, text = review.response.action, review.approved
        if not text or action not in ('MASK', 'ALLOW'):
            raise ValueError('missing_evidence')
        component = 'replacement' if action == 'MASK' else 'original'
        sealed = self.cipher.encrypt(json.dumps({
            'scope': [self.principal, thread, rid, action],
            'analysis_id': review.evidence[component]['analysis_id'], 'text': text
        }, ensure_ascii=False).encode())
        with self.connect() as db:
            if review.response.reason_code == 'admin_approved':
                db.execute('ATTACH DATABASE ? AS audit', (str(self.audit.path),))
            db.execute('BEGIN IMMEDIATE')
            if review.response.reason_code == 'admin_approved' and not db.execute("""
                SELECT 1 FROM audit.hold_reviews r JOIN audit.administrator a ON a.revision=r.revision
                JOIN audit.device d ON d.principal_id=?
                WHERE r.request_id=? AND r.status='APPROVED' AND r.claimed_at IS NOT NULL""",
                (self.principal, rid)).fetchone():
                raise ValueError('review_context_changed')
            count = db.execute('SELECT count(*) FROM paid_releases WHERE principal=? AND thread=?',
                               (self.principal, thread)).fetchone()[0]
            if count != review.previous:
                raise ValueError('history_changed')
            updated = db.execute("""UPDATE decisions SET state='POSSIBLE_EXPOSURE'
                                  WHERE id=? AND action=? AND state='AWAITING_RELEASE'""", (rid, action))
            if updated.rowcount != 1:
                raise ValueError('release_replay')
            db.execute('INSERT INTO paid_releases VALUES(?,?,?,?)',
                       (rid, self.principal, thread, sealed))
