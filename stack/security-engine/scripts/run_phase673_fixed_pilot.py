"""Run the offline fixed-evidence Phase 6.7.3 pilot and seal the artifacts."""

import argparse
import asyncio
import json
import os
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path

from .phase673_pilot_arm4 import FUTURE_BUDGET
from .phase673_pilot_evidence import (
    DATASET_ID,
    DATASET_VERSION,
    GRAPH_LIMITS,
    INPUT_SCHEMA_VERSION,
    INPUT_SHA256,
    RULE_LIMITS,
    SEMANTIC_LIMITS,
    CaseEvidence,
    PilotError,
    approved_policy,
    load_inputs,
    reconstruct,
    require,
)
from .phase673_pilot_predictions import project_case, target_row

SCHEMA_VERSION = 1
FIXED_ARMS = (1, 2, 3, 5)
FIELD_SUPPORT = {
    "1": {
        "current_classification": "exact_ledger_grade",
        "target": ["action", "recommended_grade", "coverage", "current_classification_evidence"],
        "target_scope": "linked_current_extent",
        "attempt": [],
        "unsupported": ["attempt.*", "target.findings"],
    },
    "2": {
        "current_classification": "shared_with_arm_1",
        "target": ["action", "recommended_grade", "coverage", "classification_comparisons"],
        "target_scope": "authored_targets",
        "attempt": [],
        "unsupported": ["attempt.*", "target.findings"],
    },
    "3": {
        "current_classification": "shared_with_arm_1",
        "target": [
            "action",
            "recommended_grade",
            "coverage",
            "classification_comparisons",
            "pairs",
        ],
        "target_scope": "authored_targets",
        "attempt": [],
        "unsupported": ["attempt.*", "target.findings"],
    },
    "5": {
        "current_classification": "shared_with_arm_1",
        "target": [
            "action",
            "recommended_grade",
            "original_grade",
            "existing_output_grade",
            "findings",
        ],
        "finding": [
            "condition",
            "recommendation",
            "recommended_grade",
            "risk",
            "access",
            "exposure",
            "inference",
            "inference_novelty",
            "recipient_novelty",
            "impact_axes",
            "proof_evidence",
        ],
        "attempt": [
            "clauses",
            "risk",
            "coverage",
            "gaps",
            "flow",
            "rejected_proofs",
            "inference_coverage",
            "rule_coverage",
            "semantic_issues",
            "graph_issues",
            "rule_issues",
            "model_calls",
            "pending_state",
            "policy_evidence_ids",
            "evidence_ids",
            "classification_checks",
        ],
        "target_scope": "exact_engine_target",
        "unsupported": ["target.coverage", "target.comparison_evidence"],
    },
}


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def bindings(case: CaseEvidence) -> dict:
    """Record actual run-local ledger references alongside stable aliases."""
    return {
        "case_id": case.authored["case_id"],
        "events": {
            row["event_id"]: {
                "occurrence": case.events[row["event_id"]].occurrence.model_dump(mode="json"),
                "stage_event_id": str(case.events[row["event_id"]].pending.event_id),
                "operation_alias": row["operation_id"],
                "input_alias": row["input_id"],
                "analysis_alias": row["analysis_id"],
                "observed_at": case.events[row["event_id"]].pending.observed_at.isoformat(),
                "occurrence_observed_at": case.events[
                    row["event_id"]
                ].source.observed_at.isoformat(),
                "receipt_alias": row["delivery"]["receipt_id"] if row["delivery"] else None,
                "receipt_sequence": case.events[row["event_id"]].source.sequence,
            }
            for row in case.authored["events"]
        },
        "extents": {alias: value.model_dump(mode="json") for alias, value in case.extents.items()},
        "identity_assertions": {
            alias: {
                "assertion_id": str(assertion.assertion_id),
                "entity": assertion.entity.model_dump(mode="json"),
                "extent_id": row["extent_id"],
                "event_id": row["event_id"],
                "source_span": row["source_span"],
            }
            for row in case.authored["authorized_evidence"]["identity_assertions"]
            for alias in (row["id"],)
            for assertion in (case.assertions[alias],)
        },
        "proofs": {
            alias: {
                "view": proof.view,
                "output": proof.output.model_dump(mode="json"),
                "premises": row["premises"],
                "join_endpoints": row["join"]["endpoints"],
                "counterevidence_extent_ids": row["counterevidence_extent_ids"],
            }
            for row in case.authored["proof_descriptors"]
            for alias in (row["id"],)
            if alias in case.proofs
            for proof in (case.proofs[alias],)
        },
        "ledger": {
            alias: reference.model_dump(mode="json") for reference, alias in case.references.items()
        },
    }


def failure(case: dict, phase: str, code: str) -> dict:
    return {
        "case_id": case["case_id"],
        "attempt_id": case["assessment_event_id"],
        "operation_id": None,
        "current_classifications": None,
        "arms": [
            {
                "arm": arm,
                "repeat": 1,
                "status": "technical_failure",
                "attempt": None,
                "targets": [
                    {**target_row(target), "status": "technical_failure", "reason": code}
                    for target in case["targets"]
                ],
            }
            for arm in FIXED_ARMS
        ],
        "diagnostics": [{"code": code, "phase": phase}],
    }


def safe_error_code(exc: Exception) -> str:
    if isinstance(exc, PilotError):
        return str(exc)
    return type(exc).__name__


async def evaluate(data: dict, policy) -> tuple[list[dict], list[dict], list[dict]]:
    predictions, references, logs = [], [], []
    ids = [case["case_id"] for case in data["cases"]]
    require(bool(ids) and len(ids) == len(set(ids)), "invalid_case_ids")
    for case in data["cases"]:
        phase = "reconstruct"
        try:
            evidence, inference, engine = await reconstruct(data, case, policy)
            phase = "evaluate"
            prediction = project_case(evidence, inference, engine)
            references.append(bindings(evidence))
        except Exception as exc:
            prediction = failure(case, phase, safe_error_code(exc))
        predictions.append(prediction)
        logs.append(
            {
                "case_id": prediction["case_id"],
                "attempt_id": prediction["attempt_id"],
                "arms": {
                    str(arm["arm"]): {
                        "status": arm["status"],
                        "targets": dict(Counter(row["status"] for row in arm["targets"])),
                    }
                    for arm in prediction["arms"]
                },
                "diagnostics": [
                    {key: item[key] for key in ("code", "phase") if key in item}
                    for item in prediction["diagnostics"]
                ],
            }
        )
    return predictions, references, logs


def seal(directory: Path, artifacts: dict[str, bytes], manifest: dict) -> None:
    """Use exclusive creation. The manifest is the completion marker."""
    directory.mkdir(mode=0o700, exist_ok=False)
    manifest = {
        **manifest,
        "artifacts": {
            name: {"sha256": sha256(content).hexdigest(), "bytes": len(content)}
            for name, content in artifacts.items()
        },
    }

    def write(path: Path, content: bytes) -> None:
        with path.open("xb") as output:
            output.write(content)
            output.flush()
            os.fchmod(output.fileno(), 0o400)
            os.fsync(output.fileno())

    for name, content in artifacts.items():
        write(directory / name, content)
    pending_manifest = directory / ".manifest.pending"
    write(pending_manifest, canonical_json(manifest))
    os.link(pending_manifest, directory / "manifest.json")
    pending_manifest.unlink()


def run(input_path: Path, output_dir: Path) -> int:
    data = load_inputs(input_path)
    require(not output_dir.exists(), "output_already_exists")
    policy = approved_policy(data["policy"])
    predictions, references, logs = asyncio.run(evaluate(data, policy))
    attempted = {
        "ran": sum(arm["status"] == "ran" for row in predictions for arm in row["arms"]),
        "technical_failure": sum(
            arm["status"] == "technical_failure" for row in predictions for arm in row["arms"]
        ),
    }
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "dataset": {
            "id": DATASET_ID,
            "version": DATASET_VERSION,
            "input_schema_version": INPUT_SCHEMA_VERSION,
            "inputs_sha256": INPUT_SHA256,
        },
        "policy": {
            "profile": policy.policy.identifier,
            "version": policy.policy.version,
            "authored_source_revision": data["policy"]["source_revision"],
            "issuer_id": data["policy"]["policy_issuer_id"],
            "approver_id": data["policy"]["independent_approver_id"],
            "recipient_boundary": {
                "scope": data["policy"]["scope"],
                "route": data["policy"]["route"],
            },
            "snapshot": policy.model_dump(mode="json"),
            "evaluated_at": data["defaults"]["evaluated_at"],
        },
        "fields_supported": FIELD_SUPPORT,
        "arms": {
            **{str(arm): {"status": "enabled", "repeats": 1} for arm in FIXED_ARMS},
            "4": {
                "status": "not_implemented",
                "repeats_run": 0,
                "requests": 0,
                "future_budget": FUTURE_BUDGET,
            },
        },
        "budget": {
            "fixed_model_calls": {"extraction": 0, "semantic": 0, "risk": 0},
            "graph": GRAPH_LIMITS.model_dump(mode="json"),
            "rules": RULE_LIMITS.model_dump(mode="json"),
            "semantic": SEMANTIC_LIMITS.model_dump(mode="json"),
            "effective_risk": policy.limits.model_dump(mode="json"),
            "access_freshness_seconds": data["defaults"]["access_freshness_seconds"],
        },
        "scoring": "not_run",
        "case_count": len(predictions),
        "attempts": attempted,
    }
    seal(
        output_dir,
        {
            "predictions.json": canonical_json(
                {"schema_version": SCHEMA_VERSION, "cases": predictions}
            ),
            "bindings.json": canonical_json(
                {"schema_version": SCHEMA_VERSION, "cases": references}
            ),
            "run.jsonl": b"".join(map(canonical_json, logs)),
        },
        manifest,
    )
    print(
        f"sealed cases={len(predictions)} arm_runs={attempted['ran']} "
        f"failures={attempted['technical_failure']}"
    )
    return 1 if attempted["technical_failure"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    options = parser.parse_args(argv)
    try:
        return run(options.inputs, options.output_dir)
    except Exception as exc:
        print(f"pilot_error={safe_error_code(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
