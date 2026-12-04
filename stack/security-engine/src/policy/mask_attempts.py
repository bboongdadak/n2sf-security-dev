import sqlite3
from contextlib import closing
from pathlib import Path

MAX_MASK_ATTEMPTS = 3
DEFAULT_MASK_ATTEMPT_DB = Path(__file__).resolve().parents[2] / ".runtime" / "mask-attempts.sqlite3"


class MaskAttemptStore:
    def __init__(self, path: Path):
        self.path = path

    def reserve(self, request_id: str) -> int | None:
        """Atomically reserve an attempt across requests and workers sharing this file."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS mask_attempts "
                "(request_id TEXT PRIMARY KEY, attempts INTEGER NOT NULL)"
            )
            connection.execute(
                "INSERT OR IGNORE INTO mask_attempts (request_id, attempts) VALUES (?, 0)",
                (request_id,),
            )
            updated = connection.execute(
                "UPDATE mask_attempts SET attempts = attempts + 1 "
                "WHERE request_id = ? AND attempts < ?",
                (request_id, MAX_MASK_ATTEMPTS),
            )
            if updated.rowcount == 0:
                return None
            return connection.execute(
                "SELECT attempts FROM mask_attempts WHERE request_id = ?", (request_id,)
            ).fetchone()[0]
