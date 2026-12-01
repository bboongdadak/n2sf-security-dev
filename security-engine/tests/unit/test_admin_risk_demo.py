import importlib
from pathlib import Path

from security_engine.api.admin_policy import load_classification_policy
from security_engine.storage.admin import AdminStore


def test_risk_demo_replays_the_original_engine_evidence_after_restart(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    seed = importlib.import_module("seed_admin_demo")
    url = f"sqlite:///{(tmp_path / 'admin-demo.sqlite3').as_posix()}"
    rid = "14327083-48e7-576d-a8c1-ab6604b90637"
    previous_id = "c0072981-7749-5fca-9ce6-676771daa701"
    for _ in range(2):
        store = AdminStore(
            url,
            create_schema=True,
            classification_policy=load_classification_policy(seed.DEMO_POLICY_PATH),
        )
        try:
            assert seed.seed_demo(store) == 12
            assert store.list_requests()["total"] == 12
            previous = store.detail(previous_id)
            current = store.detail(rid)
            (analysis,) = current["analyses"]
            (assessment,) = analysis["risk_assessments"]
            (finding,) = assessment["findings"]
            assert assessment["binding"]["current"]["analysis_id"] == analysis["analysis_id"]
            assert assessment["risk"] == "confirmed"
            assert finding["original_grade"] == "O"
            assert finding["recommended_grade"] == "S"
            assert finding["exposure"] == "expected"
            historical_occurrence = finding["higher_grade_extent"]["occurrence"]
            assert historical_occurrence["analysis_id"] == previous["analyses"][0]["analysis_id"]
            assert (
                historical_occurrence["event_id"] == previous["transmission_events"][0]["event_id"]
            )
            assert previous["transmission_events"][0]["verified_delivery"]
            assert len(current["decisions"]) == 1 and current["decisions"][0]["action"] == "HOLD"
            assert current["transmission_events"] == []
        finally:
            store.close()
