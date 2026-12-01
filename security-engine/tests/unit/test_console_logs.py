import importlib
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from security_engine.api.admin_models import BrowserObservation
from security_engine.storage import admin
from security_engine.storage.admin import AdminStore, AuditNotFound


def test_capture_view_excludes_only_seed_rows_and_uses_seoul_day(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    seed = importlib.import_module("seed_admin_demo")
    store = AdminStore(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}", create_schema=True)
    try:
        seed.seed_demo(store)
        assert store.console_rows(None) == []
        risk_id = UUID("14327083-48e7-576d-a8c1-ab6604b90637")
        with pytest.raises(AuditNotFound):
            store.console_detail(risk_id)
        boundary = datetime(2026, 12, 1, 15, tzinfo=UTC)
        for timestamp in (boundary - timedelta(microseconds=1), boundary):
            store.ingest_browser_observation(
                BrowserObservation(
                    request_id=uuid4(),
                    observed_at=timestamp,
                    provider="gemini.google.com",
                    reason="shared_code",
                )
            )
        (before,) = store.console_rows(date(2026, 12, 1))
        (after,) = store.console_rows(date(2026, 12, 2))
        assert before["request_id"] != after["request_id"]
        assert after["source"] == "chrome_extension"
        assert len(store.console_rows(None)) == 2
        assert store.list_requests()["total"] == 14
        # Exercise historical evidence with the issued test assessment in this isolated DB.
        monkeypatch.setattr(admin, "SEED_REQUEST_IDS", frozenset())
        detail = store.console_detail(risk_id)
        (historical,) = detail["history_sources"].values()
        assert historical["action"] == "ALLOW"
        assert historical["request_id"] == "c0072981-7749-5fca-9ce6-676771daa701"
        assert [r["request_id"] for r in store.console_rows(None) if r["combination_risk"]] == [
            str(risk_id)
        ]
    finally:
        store.close()
