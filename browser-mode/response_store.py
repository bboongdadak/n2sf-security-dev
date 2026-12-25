"""Seal browser responses with the administrator's public key in the proxy runtime."""
from contextlib import closing
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sqlite3
from uuid import UUID

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

MAX_RESPONSE_BYTES = 1024 * 1024
WRAP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def seal_evidence(public_key, evidence):
    public = serialization.load_pem_public_key(public_key)
    if not isinstance(public, rsa.RSAPublicKey):
        raise ValueError('invalid_audit_key')
    key = Fernet.generate_key()
    wrapped = public.encrypt(key, WRAP)
    payload = json.dumps(evidence, ensure_ascii=False).encode()
    return wrapped + Fernet(key).encrypt(payload)


def save_response(state, rid, text):
    """Record one complete reply. Never provision a database or open the engine key."""
    try:
        if (not isinstance(rid, str) or str(UUID(rid)) != rid or not isinstance(text, str)
                or len(text) > MAX_RESPONSE_BYTES or not text.strip() or len(text.encode()) > MAX_RESPONSE_BYTES):
            return False
        folder = Path(state)
        path = folder / 'audit.sqlite3'
        if not folder.is_dir() or not path.is_file():
            return False
        for entry in (folder, path):
            info = entry.lstat()
            if entry.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
                return False
        with closing(sqlite3.connect(path.absolute().as_uri() + '?mode=rw', uri=True, timeout=3)) as db, db:
            account = db.execute('SELECT public_key FROM administrator WHERE id=1').fetchone()
            if not account:
                return False
            token = seal_evidence(account[0], {'request_id': rid, 'text': text})
            saved = db.execute("""INSERT INTO responses(request_id,received_at,body)
                SELECT request_id,?,? FROM submissions WHERE request_id=? AND action IN ('ALLOW','MASK')
                ON CONFLICT(request_id) DO NOTHING""",
                (datetime.now(UTC).isoformat(timespec='milliseconds'), token, rid))
            return saved.rowcount == 1
    except (OSError, sqlite3.Error, ValueError, TypeError, UnsupportedAlgorithm):
        return False
