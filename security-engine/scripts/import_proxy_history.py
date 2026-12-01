"""Import Proxy B JSONL outcomes using explicit request-to-analysis bindings.

This never invents a user, scope, analysis, decision, or delivery confirmation.
Register analyses and decisions through the internal API before importing outcomes.
"""

import argparse
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, UUID, uuid5

import httpx

from security_engine.api.admin_models import TransmissionIngest


def loopback_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("admin URL must be a local HTTP origin")
    return value.rstrip("/")


def transmission_payload(event: dict, binding: dict) -> dict:
    request_id = str(UUID(event["request_id"]))
    # The producer's binding supplies an attempt identity; timestamps do not define an attempt.
    attempt_id = str(UUID(binding["attempt_id"]))
    fingerprint = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    event_id = uuid5(NAMESPACE_URL, f"n2sf-proxy-history-v1/{attempt_id}/{fingerprint}")
    payload = {
        "event_id": str(event_id),
        "attempt_id": attempt_id,
        "request_id": request_id,
        "decision_id": binding.get("decision_id"),
        "payload_analysis_id": binding.get("payload_analysis_id"),
        "payload_text_hash": binding.get("payload_text_hash"),
        "actual_recipient_scope_id": binding.get("actual_recipient_scope_id"),
        "verified_delivery": binding.get("verified_delivery", False),
        "outcome": event["outcome"],
        "observed_at": event["timestamp"],
        "upstream_status": event.get("upstream_status"),
    }
    # Validate using the same API contract, with no silent field coercions.
    return TransmissionIngest.model_validate_json(json.dumps(payload)).model_dump(mode="json")


def import_history(client: httpx.Client, history: Path, bindings: dict) -> int:
    count = 0
    with history.open(encoding="utf-8") as source:
        for line in source:
            if not line.strip():
                continue
            event = json.loads(line)
            request_id = str(UUID(event["request_id"]))
            binding = bindings.get(request_id) or bindings.get(event["request_id"])
            if binding is None:
                raise ValueError("an explicit binding is required for every request")
            response = client.post(
                "/internal/transmission-events", json=transmission_payload(event, binding)
            )
            if response.status_code not in {200, 201}:
                # Do not echo raw source records, server validation data, or credentials.
                raise RuntimeError(f"outcome import rejected: HTTP {response.status_code}")
            count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("history", type=Path)
    parser.add_argument("--bindings", required=True, type=Path)
    parser.add_argument("--api-url", default="http://127.0.0.1:8765")
    args = parser.parse_args()
    token = os.environ.get("N2SF_ADMIN_INGEST_TOKEN")
    if not token:
        parser.error("N2SF_ADMIN_INGEST_TOKEN is required")
    try:
        api_url = loopback_url(args.api_url)
        bindings = json.loads(args.bindings.read_text(encoding="utf-8"))
        if not isinstance(bindings, dict):
            raise ValueError("bindings must be an object keyed by request ID")
        with httpx.Client(
            base_url=api_url,
            headers={"X-Ingest-Token": token},
            trust_env=False,
            follow_redirects=False,
            timeout=10,
        ) as client:
            count = import_history(client, args.history, bindings)
    except (KeyError, OSError, ValueError, RuntimeError, httpx.HTTPError):
        parser.exit(1, "Import failed. Check the local API, bindings, and registered records.\n")
    print(f"Imported {count} outcomes (replaying the same events is idempotent).")


if __name__ == "__main__":
    main()
