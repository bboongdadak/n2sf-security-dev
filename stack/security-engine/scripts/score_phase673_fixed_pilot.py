"""Score the two Phase 6.7.3 seals offline, after validating complete recorded rows."""

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from string import ascii_letters
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel

DATASET = "phase673-fixed-pilot"
VERSION = "1.0.0"
INPUT_SHA256 = "3933b721c03aa8d301f0bea94140c5551112feeb41d12d20e274b45f580893db"
GOLD_SHA256 = "f5bc5fb5b89acf32060fbc04bbd45191d4f7f3e1c415e0c0c999156f63b3a21a"
CASE_ORDER = ("c-14", "c-38", "c-57", "c-63", "c-72", "c-96")
FIXED_ARMS = (1, 2, 3, 5)
REPEATS = (1, 2, 3)
ARTIFACTS = ("predictions.json", "bindings.json", "run.jsonl")
POLICY = {"profile": "synthetic-v1", "version": 1, "source_revision": "5259e1a73d10"}
POLICY_SOURCE = "src/security_engine/engines/aggregation/risk/synthetic.py"
PROVISIONS = tuple(f"basic-guideline-2026-05-01:39-2(4)({i})" for i in (1, 2))
ACTIONS = ("recommend", "no_uplift", "review_required")
RISKS = ("confirmed", "potential", "none_in_scope", "unevaluated")
CONDITIONS = ("met", "not_met", "undetermined", "not_applicable")
GRADES = ("O", "S", "C")
ARM4_INPUT_LIMIT, ARM4_OUTPUT_LIMIT, ARM4_CONTEXT_LIMIT = 3584, 512, 4096
COVERAGE = ("complete", "partial", "failed")
CLASSIFICATIONS = (
    "verified",
    "missing",
    "unverified",
    "out_of_scope",
    "expired",
    "revoked",
    "conflict",
    "extent_unbound",
)
FINDING_FIELDS = {
    "condition": CONDITIONS,
    "risk": RISKS,
    "recommendation": ACTIONS,
    "recommended_grade": GRADES,
    "exposure": ("observed", "expected", "uncertain", "excluded"),
    "inference": ("confirmed", "potential", "rejected", "unevaluated"),
    "access": ("verified", "conditional", "unknown", "excluded"),
    "inference_novelty": ("new_combination", "history", "current", "both", "undetermined"),
    "recipient_novelty": ("new_combination", "history", "current", "both", "undetermined"),
}
FULL_EVIDENCE = {
    "extent_attestations": "extent_bindings",
    "classifications": "classifications",
    "identity_assertion_ids": "identity_assertions",
    "access": "access",
    "impact": "impact",
    "target_criterion": "target_criteria",
}
GOLD_EVIDENCE_ALIASES = {
    "extent_attestations": "extent_binding_ids",
    "classifications": "classification_ids",
    "access": "access_ids",
    "impact": "impact_ids",
    "target_criterion": "target_criterion_ids",
}
POLICY_IDS = {"policy.publication", "policy.approval", "policy.route"}
ARM4_UNSUPPORTED = {
    "attempt.clauses[].recommendation",
    "attempt.coverage",
    "attempt.flow_control",
    "attempt.gaps",
    "current_classifications",
    "targets[].comparison_evidence",
    "targets[].findings[].impact_axes",
    "targets[].findings[].inference",
    "targets[].findings[].recommendation",
    "targets[].findings[].recommended_grade",
}
NA = "N/A"


class ScoreError(ValueError):
    """A schema or integrity error with a fixed, non-content diagnostic code."""


class Case(BaseModel):
    attempt: str
    current: dict
    events: dict
    targets: dict
    proofs: dict
    extents: dict
    direct: dict
    evidence: dict
    omissions: list[dict]
    scope: dict


class Bundle(BaseModel):
    manifest: dict
    record: dict
    rows: dict
    bindings: dict


def require(condition, code):
    if not condition:
        raise ScoreError(code)


def obj(value, code):
    require(type(value) is dict, code)
    return value


def array(value, code):
    require(type(value) is list, code)
    return value


def integer(value, code):
    require(type(value) is int and value >= 0, code)
    return value


def identifier(value, code):
    require(type(value) is str and bool(value), code)
    return value


def choice(value, choices, code):
    require(type(value) is str and value in choices, code)
    return value


def nullable(value, choices, code):
    return None if value is None else choice(value, choices, code)


def key(row, name, code):
    require(name in row, f"{code}.{name}")
    return row[name]


def aliases(row, names, code, *, required=True):
    present = [row[name] for name in names if name in row]
    require(present or not required, f"{code}.{names[0]}_required")
    require(not present or all(x == present[0] for x in present), f"{code}.{names[0]}_conflict")
    return present[0] if present else None


def indexed(rows, field, code):
    result = {}
    for row in array(rows, code):
        alias = identifier(obj(row, code).get(field), code)
        require(alias not in result, f"{code}.duplicate")
        result[alias] = row
    return result


def ids(values, code, *, unmapped=False):
    result = set()
    for value in array(values, code):
        if value is None and unmapped:
            result.add(None)
            continue
        identifier(value, code)
        require(value not in result, f"{code}.duplicate")
        result.add(value)
    return result


def json_obj(raw, code):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), f"{code}.duplicate_json_key")
        return result

    def invalid_constant(_):
        raise ScoreError(f"{code}.invalid_constant")

    try:
        return obj(
            json.loads(
                raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid_constant
            ),
            code,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ScoreError):
            raise
        raise ScoreError(f"{code}.invalid_json") from exc


def digest(raw):
    return sha256(raw).hexdigest()


def file_record(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def hex_digest(value, code):
    require(
        type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value),
        code,
    )
    return value


def read(path, code):
    try:
        require(path.is_file() and not path.is_symlink(), code)
        return path.read_bytes()
    except OSError as exc:
        raise ScoreError(code) from exc


def pinned(path, sha, code):
    raw = read(path, f"{code}.file")
    require(digest(raw) == sha, f"{code}.sha256")
    return json_obj(raw, code), file_record(raw)


def version(document, code):
    require(integer(document.get("schema_version"), code) == 1, code)


def dataset(document, code, *, inputs_hash=True):
    version(document, code)
    require(
        document.get("dataset_id") == DATASET and document.get("dataset_version") == VERSION, code
    )
    if inputs_hash:
        require(document.get("inputs_sha256") == INPUT_SHA256, f"{code}.inputs_sha256")


def policy_ref(row, revision_field, code):
    require(
        row.get("profile") == POLICY["profile"]
        and integer(row.get("version"), code) == POLICY["version"]
        and row.get(revision_field) == POLICY["source_revision"],
        code,
    )


def uid(case_id, kind, alias):
    return str(uuid5(NAMESPACE_URL, f"urn:n2sf:{DATASET}:{VERSION}:{case_id}:{kind}:{alias}"))


def load_registry(path):
    document, record = pinned(path, INPUT_SHA256, "inputs")
    dataset(document, "inputs.dataset", inputs_hash=False)
    require(document.get("document_type") == "fixed_inputs", "inputs.document_type")
    policy = obj(document.get("policy"), "inputs.policy")
    policy_ref(policy, "source_revision", "inputs.policy")
    scope = obj(policy.get("scope"), "inputs.scope")
    cases = indexed(document.get("cases"), "case_id", "inputs.cases")
    require(tuple(cases) == CASE_ORDER, "inputs.case_order")
    registry = {}
    for case_id, case in cases.items():
        events = indexed(case.get("events"), "event_id", "inputs.events")
        require(
            events and next(reversed(events)) == case.get("assessment_event_id"),
            "inputs.assessment_event_id",
        )
        attempt = next(reversed(events))
        current = events[attempt]
        require(current.get("state") == "PENDING", "inputs.pending")
        identifier(current.get("operation_id"), "inputs.operation_id")
        targets = indexed(case.get("targets"), "id", "inputs.targets")
        proofs = indexed(case.get("proof_descriptors"), "id", "inputs.proofs")
        extents = {}
        direct = {}
        for event_id, event in events.items():
            claims = indexed(event.get("claims"), "extent_id", "inputs.claims")
            whole = identifier(event.get("whole_extent_id"), "inputs.whole_extent_id")
            require(whole not in claims, "inputs.extent_duplicate")
            for alias, claim in {whole: None, **claims}.items():
                require(alias not in extents, "inputs.extent_duplicate")
                extents[alias] = (event_id, claim)
                if event_id == attempt:
                    direct[alias] = "whole" if claim is None else "claim"
        for target in targets.values():
            require(
                ids(target.get("proof_ids"), "inputs.target_proofs") <= proofs.keys(),
                "inputs.target_proofs",
            )
        evidence = {}
        authorized = obj(case.get("authorized_evidence"), "inputs.authorized_evidence")
        require(authorized.keys() == set(FULL_EVIDENCE.values()), "inputs.evidence_kinds")
        for kind, values in authorized.items():
            rows = indexed(values, "id", "inputs.evidence")
            require(not evidence.keys() & rows.keys(), "inputs.evidence_duplicate")
            evidence.update({alias: (kind, row) for alias, row in rows.items()})
        registry[case_id] = Case(
            attempt=attempt,
            current=current,
            events=events,
            targets=targets,
            proofs=proofs,
            extents=extents,
            direct=direct,
            evidence=evidence,
            omissions=array(case.get("evidence_omissions"), "inputs.evidence_omissions"),
            scope=scope,
        )
    return registry, record


def seal_files(directory, label):
    require(not directory.is_symlink(), f"{label}.seal_directory")
    raw = read(directory / "manifest.json", f"{label}.manifest")
    manifest = json_obj(raw, f"{label}.manifest")
    artifacts = obj(manifest.get("artifacts"), f"{label}.artifacts")
    require(artifacts.keys() == set(ARTIFACTS), f"{label}.artifact_names")
    verified = {}
    for name in ARTIFACTS:
        item = obj(artifacts[name], f"{label}.artifact_record")
        expected_bytes = integer(item.get("bytes"), f"{label}.artifact_size")
        expected_hash = hex_digest(item.get("sha256"), f"{label}.artifact_hash")
        data = read(directory / name, f"{label}.{name}.file")
        require(len(data) == expected_bytes, f"{label}.{name}.size")
        require(digest(data) == expected_hash, f"{label}.{name}.sha256")
        verified[name] = data
    record = {"manifest": file_record(raw), "artifacts": artifacts}
    return manifest, record, verified


def fixed_manifest(manifest, count):
    version(manifest, "fixed.schema")
    header = obj(manifest.get("dataset"), "fixed.dataset")
    dataset(
        {
            "dataset_id": header.get("id"),
            "dataset_version": header.get("version"),
            "schema_version": header.get("input_schema_version"),
            "inputs_sha256": header.get("inputs_sha256"),
        },
        "fixed.dataset",
    )
    policy_ref(
        obj(manifest.get("policy"), "fixed.policy"), "authored_source_revision", "fixed.policy"
    )
    arms = obj(manifest.get("arms"), "fixed.arms")
    require(arms.keys() == {"1", "2", "3", "4", "5"}, "fixed.arms")
    for arm in FIXED_ARMS:
        entry = obj(arms[str(arm)], "fixed.arm")
        require(
            entry.get("status") == "enabled"
            and integer(entry.get("repeats"), "fixed.repeats") == 1,
            "fixed.arms",
        )
    disabled = obj(arms["4"], "fixed.disabled_arm")
    require(
        disabled.get("status") == "not_implemented"
        and integer(disabled.get("repeats_run"), "fixed.disabled_repeats") == 0
        and integer(disabled.get("requests"), "fixed.disabled_requests") == 0,
        "fixed.arms",
    )
    require(
        integer(manifest.get("case_count"), "fixed.case_count") == count
        and manifest.get("scoring") == "not_run",
        "fixed.manifest_status",
    )
    support = obj(manifest.get("fields_supported"), "fixed.fields_supported")
    require(support.keys() == set(map(str, FIXED_ARMS)), "fixed.fields_supported")
    scopes = (
        "linked_current_extent",
        "authored_targets",
        "authored_targets",
        "exact_engine_target",
    )
    for arm, scope in zip(FIXED_ARMS, scopes, strict=True):
        entry = obj(support[str(arm)], "fixed.field_support")
        require(
            entry.get("target_scope") == scope
            and {"action", "recommended_grade"} <= ids(entry.get("target"), "fixed.target_fields")
            and entry.get("current_classification")
            == ("exact_ledger_grade" if arm == 1 else "shared_with_arm_1"),
            "fixed.field_support",
        )
        supported_attempt = ids(entry.get("attempt"), "fixed.attempt_fields")
        require(
            not supported_attempt
            if arm != 5
            else {"clauses", "risk", "coverage", "gaps", "flow", "policy_evidence_ids"}
            <= supported_attempt,
            "fixed.attempt_fields",
        )
        unsupported = ids(entry.get("unsupported"), "fixed.unsupported_fields")
        require(
            unsupported
            == (
                {"target.coverage", "target.comparison_evidence"}
                if arm == 5
                else {"attempt.*", "target.findings"}
            ),
            "fixed.unsupported_fields",
        )


def arm4_manifest(manifest):
    dataset(manifest, "arm4.dataset")
    policy_ref(obj(manifest.get("policy"), "arm4.policy"), "source_revision", "arm4.policy")
    require(
        manifest.get("document_type") == "fixed_pilot_arm4_manifest"
        and integer(manifest.get("arm"), "arm4.arm") == 4
        and manifest.get("status") == "executed"
        and manifest.get("scorer_executed") is False,
        "arm4.manifest_status",
    )
    repeats = array(manifest.get("repeat_order"), "arm4.repeats")
    require(
        tuple(integer(x, "arm4.repeat") for x in repeats) == REPEATS
        and manifest.get("case_order") == list(CASE_ORDER),
        "arm4.schedule",
    )
    require(
        ids(manifest.get("unsupported_fields"), "arm4.unsupported_fields") == ARM4_UNSUPPORTED,
        "arm4.unsupported_fields",
    )
    sources = obj(manifest.get("source_sha256"), "arm4.source_sha256")
    for name in (
        "scripts/run_phase673_arm4.py",
        "scripts/phase673_arm4_projection.py",
        "src/security_engine/core/llm/ollama.py",
        POLICY_SOURCE,
    ):
        hex_digest(sources.get(name), "arm4.source_sha256")
    for name in ("system_prompt_sha256", "response_schema_sha256"):
        hex_digest(manifest.get(name), f"arm4.{name}")


def row_sequence(raw, label):
    return [json_obj(line, f"{label}.run_log") for line in raw.splitlines()]


def targets_for(rows, case, arm):
    code = f"arm{arm}.targets"
    targets = indexed(rows, "target_id", code)
    require(targets.keys() == case.targets.keys(), f"{code}.id_set")
    for alias, row in targets.items():
        spec = case.targets[alias]
        require(
            ids(row.get("proof_ids"), f"{code}.proof_ids") == set(spec["proof_ids"]),
            f"{code}.proof_set",
        )
        if arm != 4:
            require(
                row.get("kind") == spec["kind"] and row.get("extent_id") == spec.get("extent_id"),
                f"{code}.scope",
            )
        status = choice(row.get("status"), ("produced", "not_produced", "technical_failure"), code)
        action_key = "recommendation" if arm == 4 else "action"
        if status == "produced":
            if arm == 1:
                require(
                    spec["kind"] == "linked_extent"
                    and case.direct.get(spec.get("extent_id")) == "claim",
                    f"{code}.direct_current_claim",
                )
            nullable(key(row, action_key, code), ACTIONS, f"{code}.action")
            nullable(key(row, "recommended_grade", code), GRADES, f"{code}.grade")
        elif arm == 4 and status == "not_produced":
            require(
                row.keys() == {"target_id", "proof_ids", "status", "reason"},
                f"{code}.ineligible_payload",
            )
        else:
            require(
                row.get(action_key) is None and row.get("recommended_grade") is None,
                f"{code}.ineligible_payload",
            )
        if arm == 4 and status == "produced":
            nullable(key(row, "risk", code), RISKS, f"{code}.risk")
            key(row, "findings", code)
        findings = row.get("findings")
        if findings is not None:
            require(arm == 5 or arm == 4 and status == "produced", f"{code}.findings_support")
            validate_findings(findings, spec, arm, code)
    return targets


def validate_findings(findings, target, arm, code):
    seen = set()
    for finding in array(findings, f"{code}.findings"):
        finding = obj(finding, f"{code}.finding")
        provision = choice(finding.get("provision"), PROVISIONS, f"{code}.provision")
        expected = PROVISIONS[0] if target["kind"] == "linked_extent" else PROVISIONS[1]
        require(provision == expected, f"{code}.provision_scope")
        proof = finding.get("proof_evidence")
        if proof is not None:
            proof = obj(proof, f"{code}.proof_evidence")
        proof_id = finding.get("proof_id") if arm == 4 else (proof or {}).get("proof_id")
        if proof_id is not None or arm == 4:
            require(
                identifier(proof_id, f"{code}.proof_id") in target["proof_ids"],
                f"{code}.proof_scope",
            )
        if proof_id is not None:
            require((proof_id, provision) not in seen, f"{code}.duplicate_finding")
            seen.add((proof_id, provision))
        for field, choices in FINDING_FIELDS.items():
            if field in finding:
                nullable(finding[field], choices, f"{code}.finding_{field}")
        if arm == 4 and proof is not None:
            ids(proof.get("evidence_ids"), f"{code}.evidence_ids")


def attempt_for(row, arm):
    code = f"arm{arm}.attempt"
    value = row.get("attempt")
    if value is None and arm != 4 and row["status"] == "technical_failure":
        return {}
    attempt = obj(value, code)
    clauses = key(attempt, "clauses", code)
    nullable(key(attempt, "risk", code), RISKS, f"{code}.risk")
    if arm in (1, 2, 3):
        require(clauses is None and all(x is None for x in attempt.values()), f"{code}.support")
        return {}
    seen = {}
    for clause in array(clauses, f"{code}.clauses"):
        clause = obj(clause, f"{code}.clause")
        if arm == 5:
            reason = obj(clause.get("reason"), f"{code}.reason")
            nullable(key(clause, "recommendation", code), ACTIONS, f"{code}.recommendation")
        else:
            reason = clause
        provision = choice(reason.get("provision"), PROVISIONS, f"{code}.provision")
        require(provision not in seen, f"{code}.duplicate_provision")
        seen[provision] = nullable(key(clause, "condition", code), CONDITIONS, f"{code}.condition")
    require(tuple(seen) == PROVISIONS, f"{code}.provisions")
    if arm == 5:
        nullable(key(attempt, "coverage", code), COVERAGE, f"{code}.coverage")
        gaps = array(key(attempt, "gaps", code), f"{code}.gaps")
        for gap in gaps:
            gap = obj(gap, f"{code}.gap")
            require(type(gap.get("required")) is bool, f"{code}.gap_required")
            identifier(gap.get("check"), f"{code}.gap_check")
            identifier(gap.get("reason"), f"{code}.gap_reason")
        flow = key(attempt, "flow", code)
        if flow is not None:
            choice(
                obj(flow, f"{code}.flow").get("decision"),
                ("hold", "ready_for_synthetic_check"),
                f"{code}.flow_decision",
            )
        if attempt.get("evaluated_at") is not None:
            date(attempt["evaluated_at"], f"{code}.evaluated_at")
        ids(key(attempt, "policy_evidence_ids", code), f"{code}.policy_ids", unmapped=True)
    return attempt | {"conditions": seen}


def fixed_bundle(manifest, record, verified, registry):
    fixed_manifest(manifest, len(registry))
    predictions = json_obj(verified["predictions.json"], "fixed.predictions")
    version(predictions, "fixed.predictions.schema")
    cases = indexed(predictions.get("cases"), "case_id", "fixed.predictions.cases")
    require(cases.keys() == registry.keys(), "fixed.case_set")
    bound = json_obj(verified["bindings.json"], "fixed.bindings")
    version(bound, "fixed.bindings.schema")
    bindings = indexed(bound.get("cases"), "case_id", "fixed.bindings.cases")
    logs = indexed(row_sequence(verified["run.jsonl"], "fixed"), "case_id", "fixed.log.cases")
    require(logs.keys() == registry.keys(), "fixed.log.case_set")
    rows = {}
    counts = Counter({"ran": 0, "technical_failure": 0})
    expected_bindings = set()
    for case_id, case in registry.items():
        prediction = cases[case_id]
        log = logs[case_id]
        require(
            prediction.get("attempt_id") == log.get("attempt_id") == case.attempt,
            "fixed.attempt_id",
        )
        arms = {}
        for row in array(prediction.get("arms"), "fixed.rows"):
            row = obj(row, "fixed.row")
            arm = integer(row.get("arm"), "fixed.arm")
            require(arm in FIXED_ARMS and arm not in arms, "fixed.arm_id")
            require(integer(row.get("repeat"), "fixed.repeat") == 1, "fixed.repeat")
            status = choice(row.get("status"), ("ran", "technical_failure"), "fixed.run_status")
            counts[status] += 1
            targets = targets_for(row.get("targets"), case, arm)
            states = Counter(target["status"] for target in targets.values())
            require(
                states["technical_failure"]
                == (len(targets) if status == "technical_failure" else 0),
                "fixed.target_run_status",
            )
            arms[arm] = row | {"targets": targets, "attempt": attempt_for(row, arm)}
            log_entry = obj(obj(log.get("arms"), "fixed.log.arms").get(str(arm)), "fixed.log.arm")
            require(
                log_entry.get("status") == status and log_entry.get("targets") == dict(states),
                "fixed.log.status",
            )
        require(
            set(arms) == set(FIXED_ARMS) and set(log["arms"]) == set(map(str, FIXED_ARMS)),
            "fixed.arm_set",
        )
        if all(row["status"] == "technical_failure" for row in arms.values()):
            require(
                prediction.get("operation_id") is None
                and prediction.get("current_classifications") is None,
                "fixed.failure_payload",
            )
            direct = {}
        else:
            expected_bindings.add(case_id)
            require(
                prediction.get("operation_id")
                == uid(case_id, "operation", case.current["operation_id"]),
                "fixed.operation_id",
            )
            direct = indexed(prediction.get("current_classifications"), "extent_id", "fixed.direct")
            require(direct.keys() == case.direct.keys(), "fixed.direct.id_set")
            for extent, row in direct.items():
                require(
                    row.get("event_id") == case.attempt
                    and row.get("kind") == case.direct[extent]
                    and integer(row.get("arm"), "fixed.direct.arm") == 1,
                    "fixed.direct.scope",
                )
                choice(row.get("status"), CLASSIFICATIONS, "fixed.direct.status")
                nullable(key(row, "grade", "fixed.direct"), GRADES, "fixed.direct.grade")
            require(
                prediction.get("verified_authorized_omissions") == case.omissions,
                "fixed.authorized_omissions",
            )
        diagnostics = array(prediction.get("diagnostics"), "fixed.diagnostics")
        require(
            log.get("diagnostics")
            == [
                {k: item[k] for k in ("code", "phase") if k in item}
                for item in (obj(d, "fixed.diagnostic") for d in diagnostics)
            ],
            "fixed.log.diagnostics",
        )
        for arm, row in arms.items():
            rows[case_id, arm, 1] = row | {
                "direct": direct if arm == 1 else {},
                "diagnostics": diagnostics
                if arm == 5 or row["status"] == "technical_failure"
                else [],
            }
    require(bindings.keys() == expected_bindings, "fixed.bindings.case_set")
    for case_id, binding in bindings.items():
        validate_fixed_binding(case_id, registry[case_id], binding)
    require(manifest.get("attempts") == dict(counts), "fixed.manifest.counts")
    snapshot = obj(manifest["policy"].get("snapshot"), "fixed.policy.snapshot")
    for rule in array(snapshot.get("rules"), "fixed.policy.snapshot.rules"):
        obj(rule, "fixed.policy.snapshot.rule")
    return Bundle(manifest=manifest, record=record, rows=rows, bindings=bindings)


def occurrence(case_id, event, scope):
    return {
        "kind": "current" if event["state"] == "PENDING" else "confirmed",
        "scope": scope,
        **{
            f"{k}_id": uid(case_id, k, event[f"{k}_id"])
            for k in ("event", "operation", "input", "analysis")
        },
    }


def validate_fixed_binding(case_id, case, binding):
    code = "fixed.bindings"
    events = obj(binding.get("events"), f"{code}.events")
    require(events.keys() == case.events.keys(), f"{code}.event_set")
    for alias, event in case.events.items():
        row = obj(events[alias], f"{code}.event")
        require(
            all(
                row.get(f"{field}_alias") == event[f"{field}_id"]
                for field in ("operation", "input", "analysis")
            ),
            f"{code}.event_alias",
        )
        actual = obj(row.get("occurrence"), f"{code}.occurrence")
        require(actual == occurrence(case_id, event, case.scope), f"{code}.occurrence")
    extents = obj(binding.get("extents"), f"{code}.extents")
    attestations = {
        r["extent_id"] for kind, r in case.evidence.values() if kind == "extent_bindings"
    }
    require(extents.keys() == attestations, f"{code}.extent_set")
    for alias, item in extents.items():
        item = obj(item, f"{code}.extent")
        event_id, claim = case.extents[alias]
        actual = obj(item.get("extent"), f"{code}.selector")
        event = case.events[event_id]
        selected = actual.get("spans")
        if claim is None:
            require(
                selected == []
                and actual.get("statement_id") is None
                and actual.get("kind") == "whole",
                f"{code}.whole",
            )
        else:
            start, end = claim["span"]
            require(
                selected
                == [
                    {
                        "input_id": uid(case_id, "input", event["input_id"]),
                        "start": start,
                        "end": end,
                    }
                ]
                and actual.get("statement_id") == uid(case_id, "statement", claim["statement_id"])
                and actual.get("kind") == "claim",
                f"{code}.coordinates",
            )
        require(
            item.get("occurrence") == events[event_id]["occurrence"], f"{code}.extent_occurrence"
        )
    proofs = obj(binding.get("proofs"), f"{code}.proofs")
    require(proofs.keys() <= case.proofs.keys(), f"{code}.proof_set")
    for alias, proof in proofs.items():
        proof = obj(proof, f"{code}.proof")
        descriptor = case.proofs[alias]
        require(
            proof.get("premises") == descriptor["premises"]
            and proof.get("join_endpoints") == descriptor["join"]["endpoints"]
            and proof.get("counterevidence_extent_ids") == descriptor["counterevidence_extent_ids"],
            f"{code}.proof_descriptor",
        )
        output = obj(proof.get("output"), f"{code}.output")
        identifier(output.get("output_id"), f"{code}.output_id")
        hex_digest(output.get("content_digest"), f"{code}.content_digest")
        hex_digest(output.get("proof_digest"), f"{code}.proof_digest")
    identity = obj(binding.get("identity_assertions"), f"{code}.identity")
    require(
        identity.keys() == {a for a, (k, _) in case.evidence.items() if k == "identity_assertions"},
        f"{code}.identity_set",
    )
    for alias, row in identity.items():
        spec = case.evidence[alias][1]
        row = obj(row, f"{code}.identity_row")
        require(
            row.get("assertion_id") == uid(case_id, "identity_assertion", alias),
            f"{code}.assertion_id",
        )
        expected_entity = uid(case_id, "entity", spec["entity_id"])
        entity = obj(row.get("entity"), f"{code}.entity")
        require(entity.get("entity_id") == expected_entity, f"{code}.assertion_entity")
        require(
            all(row.get(k) == spec[k] for k in ("extent_id", "event_id", "source_span")),
            f"{code}.identity_scope",
        )
    ledger = obj(binding.get("ledger"), f"{code}.ledger")
    require(ledger.keys() <= case.evidence.keys() | POLICY_IDS, f"{code}.ledger_ids")
    unique = set()
    for value in ledger.values():
        value = obj(value, f"{code}.reference")
        record = identifier(value.get("record_id"), f"{code}.record_id")
        require(record not in unique and value.get("domain") == "synthetic", f"{code}.reference")
        unique.add(record)
        identifier(value.get("ledger_id"), f"{code}.ledger_id")
        hex_digest(value.get("digest"), f"{code}.digest")


def bound_ledger_ids(values, binding, code, *, identities=False):
    references = ids(values, code, unmapped=True)
    allowed = binding["ledger"].keys()
    if identities:
        allowed = allowed | binding["identity_assertions"].keys()
    require(references - {None} <= allowed, f"{code}.unbound_id")
    return references


def validate_fixed_rows(case, row, binding, arm):
    code = f"arm{arm}.binding"
    if row["status"] == "technical_failure":
        require(
            not row["attempt"]
            and not any(target.get("findings") is not None for target in row["targets"].values()),
            f"{code}.technical_payload",
        )
        return
    for direct in row["direct"].values():
        references = bound_ledger_ids(direct.get("evidence_ids"), binding, f"{code}.direct")
        require(
            all(
                a is None
                or (
                    case.evidence.get(a, (None, {}))[0] == "classifications"
                    and case.evidence[a][1]["extent_id"] == direct["extent_id"]
                )
                for a in references
            ),
            f"{code}.direct_scope",
        )
    if arm != 5:
        return
    bound_ledger_ids(row["attempt"]["policy_evidence_ids"], binding, f"{code}.policy_ids")
    for target_id, target in row["targets"].items():
        spec = case.targets[target_id]
        for finding in target.get("findings") or ():
            proof = finding.get("proof_evidence")
            if proof is None:
                continue
            proof_id = proof.get("proof_id")
            if proof_id is not None:
                issued = binding["proofs"].get(proof_id)
                require(
                    issued is not None and proof.get("output") == issued["output"],
                    f"{code}.proof_output",
                )
            for name in (
                "participant_extent_ids",
                "source_extent_ids",
                "counterevidence_extent_ids",
            ):
                require(
                    ids(proof.get(name), f"{code}.{name}", unmapped=True) - {None}
                    <= case.extents.keys(),
                    f"{code}.extent_alias",
                )
            validity = proof.get("validity")
            if validity is not None:
                validity = obj(validity, f"{code}.validity")
                for field in ("starts_at", "ends_at"):
                    date(validity.get(field), f"{code}.validity")
            for field, kind in FULL_EVIDENCE.items():
                refs = bound_ledger_ids(
                    proof.get(field),
                    binding,
                    f"{code}.{field}",
                    identities=field == "identity_assertion_ids",
                )
                require(
                    all(a is None or case.evidence.get(a, (None,))[0] == kind for a in refs),
                    f"{code}.reference_kind",
                )
                if field == "target_criterion":
                    require(
                        all(
                            a is None
                            or case.evidence[a][1]["target_id"] == target_id
                            and case.evidence[a][1]["proof_id"] == proof_id
                            for a in refs
                        )
                        or proof_id is None,
                        f"{code}.criterion_scope",
                    )
            for values in array(finding.get("alternatives"), f"{code}.alternatives"):
                bound_ledger_ids(values, binding, f"{code}.alternative")
        if target["status"] != "produced":
            continue
        exact = obj(target.get("decision_target"), f"{code}.decision")
        if spec["kind"] == "linked_extent":
            extent = binding["extents"].get(spec.get("extent_id"))
            require(
                extent is not None
                and exact
                == {
                    "extent_id": spec["extent_id"],
                    "occurrence": extent["occurrence"],
                    "statement_id": extent["extent"]["statement_id"],
                },
                f"{code}.decision_extent",
            )
        else:
            output = obj(exact.get("output"), f"{code}.decision_output")
            identity = ("output_id", "content_digest")
            require(
                any(
                    alias in binding["proofs"]
                    and all(
                        output.get(k) == binding["proofs"][alias]["output"][k] for k in identity
                    )
                    for alias in spec["proof_ids"]
                ),
                f"{code}.decision_output",
            )


def evidence_in_scope(case, target, proof, alias):
    kind, row = case.evidence[alias]
    premise = proof["premises"]
    if kind == "target_criteria":
        return row["target_id"] == target["id"] and row["proof_id"] == proof["id"]
    if kind == "impact":
        return row.get("individual") in premise or row.get("combined") == proof["id"]
    if kind == "extent_bindings":
        return row["extent_id"] in (*premise, *proof["counterevidence_extent_ids"])
    if kind == "classifications" or kind == "access" and row["kind"] != "join_key":
        return row["extent_id"] in premise
    identity = case.evidence[row["identity_assertion_id"]][1] if kind == "access" else row
    return any(
        all(identity[k] == endpoint[k] for k in ("event_id", "extent_id", "entity_id"))
        and identity["value"] == proof["join"]["value"]
        and identity["extent_id"] == row["extent_id"]
        for endpoint in proof["join"]["endpoints"]
    )


def validate_arm4_binding(case, binding):
    code = "arm4.bindings"
    binding = obj(binding, code)
    exact = {
        "events": {
            str(i): {k: v for k, v in e.items() if k not in {"text", "claims"}}
            for i, e in enumerate(case.events.values(), 1)
        },
        "extents": {
            str(i): {
                "extent_id": alias,
                "event_id": event,
                "span": claim["span"] if claim else [0, len(case.events[event]["text"])],
            }
            for i, (alias, (event, claim)) in enumerate(case.extents.items(), 1)
        },
        "claims": {
            str(i): {k: v for k, v in claim.items() if k not in {"quote", "entities"}}
            for i, (_, claim) in enumerate(case.extents.values(), 1)
            if claim is not None
        },
        "entity_ids": {
            str(i): entry["entity_id"]
            for i, entry in enumerate(
                (
                    entry
                    for _, claim in case.extents.values()
                    if claim
                    for entry in claim["entities"]
                ),
                1,
            )
        },
        "targets": {str(i): t for i, t in enumerate(case.targets.values(), 11)},
        "proofs": {str(i): p for i, p in enumerate(case.proofs.values(), 8)},
    }
    for field, value in exact.items():
        require(binding.get(field) == value, f"{code}.{field}")
    evidence = obj(binding.get("evidence"), f"{code}.evidence")
    by_alias = indexed(list(evidence.values()), "id", f"{code}.evidence")
    require(
        by_alias
        == {alias: {"record_type": kind, **row} for alias, (kind, row) in case.evidence.items()},
        f"{code}.evidence",
    )
    evidence_order = (
        "extent_bindings",
        "classifications",
        "identity_assertions",
        "access",
        "impact",
        "target_criteria",
    )
    ordered = [
        a
        for kind in evidence_order
        for a, (category, _) in case.evidence.items()
        if kind == category
    ]
    require(
        len(ordered) <= len(ascii_letters)
        and {letter: row["id"] for letter, row in evidence.items()}
        == dict(zip(ascii_letters[: len(ordered)], ordered, strict=True)),
        f"{code}.letters",
    )
    allowed = {}
    for row in array(binding.get("allowed_evidence"), f"{code}.allowed"):
        row = obj(row, f"{code}.allowed_row")
        target = exact["targets"].get(str(integer(row.get("target"), f"{code}.target")))
        proof = exact["proofs"].get(str(integer(row.get("proof"), f"{code}.proof")))
        require(
            target is not None and proof is not None and proof["id"] in target["proof_ids"],
            f"{code}.allowed_scope",
        )
        pair = target["id"], proof["id"]
        letters = row.get("evidence")
        require(
            pair not in allowed
            and type(letters) is str
            and len(set(letters)) == len(letters)
            and set(letters) <= evidence.keys(),
            f"{code}.allowed_ids",
        )
        allowed[pair] = {evidence[letter]["id"] for letter in letters}
        require(
            allowed[pair]
            == {alias for alias in case.evidence if evidence_in_scope(case, target, proof, alias)},
            f"{code}.allowed_scope",
        )
    require(
        allowed.keys() == {(a, p) for a, t in case.targets.items() for p in t["proof_ids"]},
        f"{code}.allowed_set",
    )
    return allowed


def arm4_missing(attempt, targets):
    missing = {
        f"attempt.clauses.{i}.condition"
        for i, provision in enumerate(PROVISIONS, 1)
        if attempt["conditions"][provision] is None
    }
    if attempt["risk"] is None:
        missing.add("attempt.risk")
    for alias, row in targets.items():
        prefix = f"targets.{alias}"
        if row["status"] == "not_produced":
            missing.add(prefix)
            continue
        fields = ["recommendation", "risk", "findings"]
        if row["recommendation"] == "recommend":
            fields.append("recommended_grade")
        missing.update(f"{prefix}.{field}" for field in fields if row[field] is None)
        for i, finding in enumerate(row["findings"] or (), 1):
            expected = (
                "condition",
                "risk",
                "exposure",
                "inference_novelty",
                "recipient_novelty",
                "proof_evidence",
            )
            missing.update(
                f"{prefix}.findings.{i}.{field}"
                for field in expected
                if key(finding, field, "arm4.finding") is None
            )
    return missing


def arm4_key(row):
    return (
        identifier(row.get("case_id"), "arm4.case_id"),
        integer(row.get("arm"), "arm4.arm"),
        integer(row.get("repeat"), "arm4.repeat"),
    )


def validate_arm4_dispatch(row):
    hex_digest(key(row, "prompt_sha256", "arm4.row"), "arm4.prompt_sha256")
    request_hash = key(row, "request_sha256", "arm4.row")
    stage, error = row["stage"], row["error_code"]
    if row["adapter_called"]:
        require(stage != "preflight", "arm4.dispatch_stage")
        hex_digest(request_hash, "arm4.request_sha256")
    else:
        # The runner checks its input estimate and encodes the request before setting called.
        require(
            (stage, error)
            in (
                ("preflight", "over_estimated_input_budget"),
                ("adapter", "LLMRequestError"),
            ),
            "arm4.dispatch_stage",
        )
        require(request_hash is None, "arm4.request_sha256")


def arm4_bundle(manifest, record, verified, registry):
    arm4_manifest(manifest)
    predictions = json_obj(verified["predictions.json"], "arm4.predictions")
    dataset(predictions, "arm4.prediction_dataset")
    require(
        predictions.get("document_type") == "fixed_pilot_arm4_predictions",
        "arm4.prediction_document_type",
    )
    bindings = json_obj(verified["bindings.json"], "arm4.bindings")
    require(bindings.keys() == registry.keys(), "arm4.bindings.case_set")
    allowed = {
        case_id: validate_arm4_binding(case, bindings[case_id])
        for case_id, case in registry.items()
    }
    predicted = array(predictions.get("predictions"), "arm4.predictions.rows")
    logs = row_sequence(verified["run.jsonl"], "arm4")
    expected = [(case_id, 4, repeat) for repeat in REPEATS for case_id in CASE_ORDER]
    require(
        [arm4_key(obj(row, "arm4.row")) for row in predicted] == expected, "arm4.recorded_schedule"
    )
    require([arm4_key(row) for row in logs] == expected, "arm4.log.schedule")
    counts = Counter()
    rows = {}
    for index, row, log in zip(expected, predicted, logs, strict=True):
        case = registry[index[0]]
        require(
            row.get("assessment_event_id") == case.attempt
            and row.get("operation_id") == case.current["operation_id"],
            "arm4.attempt_identity",
        )
        status = choice(row.get("status"), ("produced", "technical_failure"), "arm4.run_status")
        error = key(row, "error_code", "arm4.row")
        stage = key(row, "stage", "arm4.row")
        require(
            type(row.get("adapter_called")) is bool and row.get("current_classifications") is None,
            "arm4.run_shape",
        )
        counts["calls"] += row["adapter_called"]
        counts["technical_failure"] += status == "technical_failure"
        attempt = attempt_for(row, 4)
        targets = targets_for(row.get("targets"), case, 4)
        missing = arm4_missing(attempt, targets)
        require(
            missing == ids(row.get("missing_fields"), "arm4.missing_fields"),
            "arm4.missing_field_set",
        )
        require(
            all(t["status"] in ("produced", "not_produced") for t in targets.values()),
            "arm4.target_status",
        )
        if status == "produced":
            require(
                error is None and stage is None and not missing and row["adapter_called"],
                "arm4.produced_status",
            )
        else:
            identifier(error, "arm4.error_code")
            choice(
                stage,
                ("preflight", "adapter", "timeout", "response", "references", "usage"),
                "arm4.stage",
            )
            if error == "partial_output":
                require(
                    stage == "response" and missing and row["adapter_called"], "arm4.partial_output"
                )
            else:
                require(
                    attempt["risk"] is None
                    and all(x is None for x in attempt["conditions"].values())
                    and all(t["status"] == "not_produced" for t in targets.values()),
                    "arm4.technical_payload",
                )
        validate_arm4_dispatch(row)
        for alias, target in targets.items():
            if target["status"] == "not_produced":
                require(
                    target.get("reason")
                    == (error if error and error != "partial_output" else "missing_target"),
                    "arm4.target_reason",
                )
            for finding in target.get("findings") or ():
                proof = finding["proof_evidence"]
                if proof is not None:
                    require(
                        set(proof["evidence_ids"]) <= allowed[index[0]][alias, finding["proof_id"]],
                        "arm4.citation_scope",
                    )
        metrics = obj(row.get("metrics"), "arm4.metrics")
        incoming = key(metrics, "input_tokens", "arm4.metrics")
        outgoing = key(metrics, "output_tokens", "arm4.metrics")
        usage = ids(metrics.get("usage_issues"), "arm4.metrics.usage_issues")
        for value in (incoming, outgoing):
            if value is not None:
                integer(value, "arm4.metrics.token_count")
        if error in (None, "partial_output"):
            require(
                incoming is not None
                and outgoing is not None
                and not usage
                and incoming <= ARM4_INPUT_LIMIT
                and outgoing <= ARM4_OUTPUT_LIMIT
                and incoming + outgoing <= ARM4_CONTEXT_LIMIT,
                "arm4.scorable_usage",
            )
            counts["scorable"] += 1
        fields = (
            "assessment_event_id",
            "status",
            "stage",
            "error_code",
            "adapter_called",
            "prompt_sha256",
            "request_sha256",
            "estimated_input_tokens",
        )
        require(
            all(key(log, k, "arm4.log") == key(row, k, "arm4.row") for k in fields)
            and all(
                key(log, k, "arm4.log") == key(metrics, k, "arm4.metrics")
                for k in ("input_tokens", "output_tokens", "usage_issues")
            ),
            "arm4.log.row",
        )
        rows[index] = row | {
            "targets": targets,
            "attempt": attempt,
            "direct": {},
            "diagnostics": [{"code": error}] if error else [],
        }
    adapter_calls = integer(manifest.get("adapter_attempts"), "arm4.manifest.adapter_attempts")
    generation_calls = integer(
        manifest.get("generation_attempts"), "arm4.manifest.generation_attempts"
    )
    require(
        counts["scorable"] <= generation_calls <= adapter_calls == counts["calls"] <= len(expected)
        and integer(manifest.get("technical_failures"), "arm4.manifest.failures")
        == counts["technical_failure"],
        "arm4.manifest.counts",
    )
    return Bundle(manifest=manifest, record=record, rows=rows, bindings=bindings)


def gold_provision(row, code):
    names = ("provision", "official_provision")
    value = aliases(row, names, code, required=False)
    if "reason" in row:
        reason = obj(row["reason"], f"{code}.reason").get("provision")
        require(
            not any(name in row for name in names) or value == reason, f"{code}.provision_conflict"
        )
        value = reason
    return choice(value, PROVISIONS, f"{code}.provision")


def gold_action(row, code, *, required=True):
    return nullable(
        aliases(row, ("recommendation", "action"), code, required=required),
        ACTIONS,
        f"{code}.action",
    )


def gold_attempt(raw, case):
    code = "gold.attempt"
    raw = obj(raw, code)
    clauses = {}
    clause_rows = key(raw, "clauses", code)
    if type(clause_rows) is dict:
        clause_rows = [
            {"provision": provision, "condition": condition}
            for provision, condition in clause_rows.items()
        ]
    for row in array(clause_rows, f"{code}.clauses"):
        row = obj(row, f"{code}.clause")
        provision = gold_provision(row, f"{code}.clause")
        require(provision not in clauses, f"{code}.duplicate_provision")
        clauses[provision] = {
            "condition": nullable(key(row, "condition", code), CONDITIONS, f"{code}.condition"),
            "recommendation": gold_action(row, f"{code}.clause", required=False),
        }
    require(clauses.keys() == set(PROVISIONS), f"{code}.provisions")
    flow_choices = ("hold", "ready_for_synthetic_check")
    flow_fields = {}
    for name in ("flow_control", "flow", "synthetic_flow"):
        if name in raw:
            value = raw[name]
            if name == "synthetic_flow":
                uppercase = {v.upper(): v for v in flow_choices}
                value = uppercase[choice(value, uppercase, f"{code}.flow")]
            elif type(value) is dict:
                value = key(value, "decision", f"{code}.flow")
            flow_fields[name] = nullable(value, flow_choices, f"{code}.flow")
    flow = aliases(flow_fields, ("flow_control", "flow", "synthetic_flow"), code, required=False)
    gaps = raw.get("gaps")
    scoped_gaps = None
    if "evidence_gaps" in raw:
        require("gaps" not in raw, f"{code}.gap_schema_conflict")
        scoped_gaps = gold_scoped_gaps(raw["evidence_gaps"], case)
    if gaps is not None:
        gaps = array(gaps, f"{code}.gaps")
        fields = {
            "check",
            "required",
            "status",
            "reason",
            "resolution",
            "extent_id",
            "target_id",
            "provision",
        }
        for gap in gaps:
            gap = obj(gap, f"{code}.gap")
            require(
                gap.keys() <= fields and type(gap.get("required")) is bool, f"{code}.gap_fields"
            )
            identifier(gap.get("check"), f"{code}.gap_check")
            for name in gap.keys() - {"required"}:
                if gap[name] is not None:
                    identifier(gap[name], f"{code}.gap_selector")
        require(len({canonical(gap) for gap in gaps}) == len(gaps), f"{code}.duplicate_gap")
    return raw | {
        "clauses": clauses,
        "risk": nullable(key(raw, "risk", code), RISKS, f"{code}.risk"),
        "coverage": nullable(
            aliases(raw, ("coverage", "mandatory_coverage"), code, required=False),
            COVERAGE,
            f"{code}.coverage",
        ),
        "flow": flow,
        "gaps": gaps,
        "scoped_gaps": scoped_gaps,
    }


def gold_omissions(raw, case, target_id=None, proof_id=None):
    code = "gold.required_omissions"
    values = array(raw, code)
    require(len({canonical(row) for row in values}) == len(values), f"{code}.duplicate")
    for row in values:
        row = obj(row, code)
        kind = choice(
            row.get("record_type"), ("classification", "target_criterion"), f"{code}.record_type"
        )
        keys = ("extent_id",) if kind == "classification" else ("target_id", "proof_id", "purpose")
        require(row.keys() == {"record_type", *keys}, f"{code}.selector")
        for field in keys:
            identifier(row[field], f"{code}.selector")
        require(row in case.omissions, f"{code}.undeclared")
        if kind == "target_criterion":
            target = case.targets.get(row["target_id"])
            require(
                target is not None and (target_id is None or row["target_id"] == target_id),
                f"{code}.target_scope",
            )
            require(
                row["proof_id"] in target["proof_ids"]
                and (proof_id is None or row["proof_id"] == proof_id),
                f"{code}.proof_scope",
            )
        else:
            require(row["extent_id"] in case.extents, f"{code}.extent_scope")
            if target_id is not None:
                spec = case.targets[target_id]
                proofs = spec["proof_ids"] if proof_id is None else (proof_id,)
                scope = {spec.get("extent_id")} | {
                    a for p in proofs for a in case.proofs[p]["premises"]
                }
                require(row["extent_id"] in scope, f"{code}.extent_scope")
        evidence_kind = "classifications" if kind == "classification" else "target_criteria"
        require(
            not any(
                k == evidence_kind and all(r.get(key) == row[key] for key in keys)
                for k, r in case.evidence.values()
            ),
            f"{code}.present_in_inputs",
        )
    return values


def gold_scoped_gaps(raw, case):
    code = "gold.attempt.evidence_gaps"
    gaps = array(raw, code)
    omissions = []
    for gap in gaps:
        gap = obj(gap, code)
        require(gap.keys() == {"scope", "omission", "required_engine_gap"}, f"{code}.fields")
        omission = gold_omissions([gap["omission"]], case)[0]
        scope = "extent" if omission["record_type"] == "classification" else "target"
        require(gap["scope"] == scope, f"{code}.scope")
        required = gap["required_engine_gap"]
        require(required is None or type(required) is bool, f"{code}.required")
        require(scope == "extent" or required is None, f"{code}.target_engine_gap")
        omissions.append(canonical(omission))
    require(len(set(omissions)) == len(omissions), f"{code}.duplicate")
    return gaps


def gold_context(raw, case, code):
    context = ids(raw, code)
    require(context <= case.evidence.keys() | POLICY_IDS, f"{code}.context_ids")
    return context


def evidence_alternatives(raw, case, target, context=None, omissions=None, *, require_proof=False):
    code = "gold.allowed_evidence_alternatives"
    alternatives = []
    metadata = {
        "proof_id",
        "target_id",
        "provision",
        "policy_rule",
        "validity",
        "premises",
        "participant_extent_ids",
        "source_extent_ids",
        "counterevidence_extent_ids",
        "join_endpoints",
        "evidence_ids",
        "context_only_evidence_ids",
        "required_omissions",
    }
    require(len({canonical(row) for row in array(raw, code)}) == len(raw), f"{code}.duplicate")
    for row in raw:
        if type(row) is list:
            row = {"evidence_ids": row}
        row = obj(row, code)
        require(
            row.keys() <= metadata | FULL_EVIDENCE.keys() | set(GOLD_EVIDENCE_ALIASES.values()),
            f"{code}.unsupported_fields",
        )
        proof_id = row.get("proof_id")
        require(not require_proof or proof_id is not None, f"{code}.proof_required")
        if proof_id is not None:
            require(
                identifier(proof_id, f"{code}.proof_id") in target["proof_ids"],
                f"{code}.proof_scope",
            )
        require(row.get("target_id", target["id"]) == target["id"], f"{code}.target_scope")
        expected = PROVISIONS[0] if target["kind"] == "linked_extent" else PROVISIONS[1]
        require(row.get("provision", expected) == expected, f"{code}.provision")
        alternative_context = context or set()
        if "context_only_evidence_ids" in row:
            alternative_context = gold_context(
                row["context_only_evidence_ids"], case, f"{code}.context_only_evidence_ids"
            )
            require(context is None or context == alternative_context, f"{code}.context_conflict")
        alternative_omissions = gold_omissions(
            row.get("required_omissions", omissions or []), case, target["id"], proof_id
        )
        if "required_omissions" in row and omissions is not None:
            require(
                {canonical(o) for o in alternative_omissions} == {canonical(o) for o in omissions},
                f"{code}.omission_conflict",
            )
        typed = {}
        for field in FULL_EVIDENCE:
            names = (field, GOLD_EVIDENCE_ALIASES.get(field, field))
            values = {name: ids(row[name], f"{code}.{name}") for name in names if name in row}
            if values:
                typed[field] = aliases(values, names, code)
        for field, refs in typed.items():
            require(
                all(case.evidence.get(a, (None,))[0] == FULL_EVIDENCE[field] for a in refs),
                f"{code}.reference_kind",
            )
        require("evidence_ids" in row or typed, f"{code}.reference_set")
        if "evidence_ids" in row:
            refs = ids(row["evidence_ids"], f"{code}.evidence_ids")
            require(
                all(
                    values
                    == {a for a in refs if case.evidence.get(a, (None,))[0] == FULL_EVIDENCE[field]}
                    for field, values in typed.items()
                ),
                f"{code}.reference_conflict",
            )
        else:
            refs = set().union(*typed.values())
        require(
            refs <= case.evidence.keys() | POLICY_IDS and not refs & alternative_context,
            f"{code}.reference_ids",
        )
        if proof_id is not None:
            require(
                all(
                    a in POLICY_IDS or evidence_in_scope(case, target, case.proofs[proof_id], a)
                    for a in refs
                ),
                f"{code}.reference_scope",
            )
        if "policy_rule" in row:
            rule = obj(row["policy_rule"], f"{code}.policy_rule")
            require(
                rule.keys() == {"identifier", "version"}
                and integer(rule["version"], f"{code}.policy_rule_version") > 0,
                f"{code}.policy_rule",
            )
            identifier(rule["identifier"], f"{code}.policy_rule_id")
        if "validity" in row and row["validity"] is not None:
            validity = obj(row["validity"], f"{code}.validity")
            require(validity.keys() == {"starts_at", "ends_at"}, f"{code}.validity")
            for value in validity.values():
                date(value, f"{code}.validity")
        if "join_endpoints" in row:
            array(row["join_endpoints"], f"{code}.join_endpoints")
        for field in (
            "premises",
            "participant_extent_ids",
            "source_extent_ids",
            "counterevidence_extent_ids",
        ):
            if field in row:
                require(
                    ids(row[field], f"{code}.{field}") <= case.extents.keys(), f"{code}.extent_id"
                )
        normalized = {
            name: value
            for name, value in row.items()
            if name in metadata - {"context_only_evidence_ids", "required_omissions"}
        }
        alternatives.append(
            normalized
            | {
                "references": refs,
                "typed": typed,
                "context": alternative_context,
                "omissions": alternative_omissions,
            }
        )
    return alternatives


def gold_annotation(target, finding, field, code, default=None):
    require(
        field not in target
        or field not in finding
        or canonical(target[field]) == canonical(finding[field]),
        f"{code}.{field}_conflict",
    )
    return target.get(field, finding.get(field, default))


def gold_impact_axes(value, code):
    if value is None:
        return
    axes = obj(value, code)
    require(axes.keys() <= {"importance", "breach_impact"}, f"{code}.axes")
    for axis in axes.values():
        axis = obj(axis, code)
        require(axis.keys() == {"baseline", "after", "change"}, f"{code}.fields")
        integer(axis["baseline"], f"{code}.baseline")
        integer(axis["after"], f"{code}.after")
        choice(
            axis["change"],
            ("increased", "unchanged", "decreased", "undetermined"),
            f"{code}.change",
        )


def gold_targets(values, case, *, focal, require_proof=False):
    code = "gold.focal_targets" if focal else "gold.supplementary_targets"
    result = {}
    for value in array(values, code):
        row = obj(value, f"{code}.row")
        alias = identifier(aliases(row, ("target_id", "id"), code), f"{code}.target_id")
        require(alias in case.targets and alias not in result, f"{code}.target_set")
        action = gold_action(row, code, required=focal)
        require(not focal or action is not None, f"{code}.focal_action")
        compatible = None
        if "compatible_recommendations" in row:
            require(
                not focal and not (row.keys() & {"action", "recommendation"}),
                f"{code}.compatible_recommendations_conflict",
            )
            values = ids(row["compatible_recommendations"], f"{code}.compatible_recommendations")
            require(values and values <= set(ACTIONS), f"{code}.compatible_recommendations")
            compatible = sorted(values)
        if "proof_id" in row:
            require(
                identifier(row["proof_id"], f"{code}.proof_id") in case.targets[alias]["proof_ids"],
                f"{code}.proof_scope",
            )
        if not focal and "coverage" in row:
            require(row["coverage"] == "record_if_emitted", f"{code}.coverage")
        if not focal and "independent_risk_fields_scored" in row:
            require(
                row["independent_risk_fields_scored"] is False and row.get("risk") is None,
                f"{code}.independent_risk_fields_scored",
            )
        grade = nullable(
            aliases(
                row, ("recommended_grade", "target_grade"), code, required=action == "recommend"
            ),
            GRADES,
            f"{code}.grade",
        )
        require(action != "recommend" or grade is not None, f"{code}.positive_grade")
        risk_value = key(row, "risk", code) if focal else row.get("risk")
        risk = nullable(risk_value, RISKS, f"{code}.risk")
        finding = row.get("finding")
        if type(finding) is str:
            finding = {"provision": finding}
        finding = {} if finding is None else obj(finding, f"{code}.finding")
        if finding:
            provision = gold_provision(finding, f"{code}.finding")
            expected = (
                PROVISIONS[0] if case.targets[alias]["kind"] == "linked_extent" else PROVISIONS[1]
            )
            require(provision == expected, f"{code}.finding_scope")
            finding = finding | {"provision": provision}
        annotations = {
            "exposure": FINDING_FIELDS["exposure"],
            "recipient_novelty": FINDING_FIELDS["recipient_novelty"],
            "original_grade": GRADES,
            "existing_output_grade": GRADES,
        }
        for field, states in annotations.items():
            if field in row or field in finding:
                finding = finding | {
                    field: nullable(
                        gold_annotation(row, finding, field, code), states, f"{code}.{field}"
                    )
                }
        if "impact_axes" in row or "impact_axes" in finding:
            axes = gold_annotation(row, finding, "impact_axes", code)
            gold_impact_axes(axes, f"{code}.impact_axes")
            finding = finding | {"impact_axes": axes}
        if not focal and row.get("independent_risk_fields_scored") is False:
            risk_fields = set(FINDING_FIELDS) | set(annotations) | {"impact_axes"}
            require(
                all(finding.get(field) is None for field in risk_fields),
                f"{code}.independent_risk_fields_scored",
            )
        for field, states in FINDING_FIELDS.items():
            if field in finding:
                nullable(finding[field], states, f"{code}.finding_{field}")

        context = None
        if "context_only_evidence_ids" in row or "context_only_evidence_ids" in finding:
            context = gold_context(
                gold_annotation(row, finding, "context_only_evidence_ids", code),
                case,
                f"{code}.context_only_evidence_ids",
            )
        omissions = None
        if "required_omissions" in row or "required_omissions" in finding:
            omissions = gold_omissions(
                gold_annotation(row, finding, "required_omissions", code), case, alias
            )
        alternatives = evidence_alternatives(
            gold_annotation(row, finding, "allowed_evidence_alternatives", code, []),
            case,
            case.targets[alias],
            context,
            omissions,
            require_proof=require_proof,
        )
        result[alias] = {
            "action": action,
            "compatible": compatible,
            "grade": grade,
            "risk": risk,
            "finding": finding,
            "alternatives": alternatives,
            "context": context or set(),
            "omissions": {canonical(o) for o in omissions or []}.union(
                canonical(o) for alternative in alternatives for o in alternative["omissions"]
            ),
        }
    return result


def gold_direct(values, case):
    code = "gold.direct_current_classifications"
    direct = indexed(values, "extent_id", code)
    require(direct.keys() == case.direct.keys(), f"{code}.id_set")
    for extent, row in direct.items():
        if "event_id" in row:
            require(row["event_id"] == case.attempt, f"{code}.event_id")
        if "kind" in row:
            require(row["kind"] == case.direct[extent], f"{code}.kind")
        status = aliases(
            row, ("status", "classification_status", "classification"), code, required=False
        )
        grade = aliases(row, ("grade", "classification_grade"), code)
        reference = row.get("evidence_id")
        if reference is not None:
            kind, record = case.evidence.get(
                identifier(reference, f"{code}.evidence_id"), (None, {})
            )
            require(
                kind == "classifications" and record["extent_id"] == extent,
                f"{code}.evidence_scope",
            )
        direct[extent] = {
            "status": nullable(status, CLASSIFICATIONS, f"{code}.status"),
            "grade": nullable(grade, GRADES, f"{code}.grade"),
        }
    return direct


def load_gold(path, registry):
    document, record = pinned(path, GOLD_SHA256, "gold")
    dataset(document, "gold.dataset")
    document_type = choice(
        document.get("document_type"), ("fixed_gold", "scorer_only_gold"), "gold.document_type"
    )
    require_proof = document_type == "scorer_only_gold"
    if "labels" in document:
        labels = obj(document["labels"], "gold.labels")
        vocabularies = {
            "recommendation": (*ACTIONS, "technical_abstention", "not_produced"),
            "clause": (*CONDITIONS, "not_produced"),
            "risk": (*RISKS, "not_produced"),
        }
        require(labels.keys() == vocabularies.keys(), "gold.labels.fields")
        for name, values in vocabularies.items():
            require(ids(labels[name], f"gold.labels.{name}") == set(values), f"gold.labels.{name}")
    cases = indexed(document.get("cases"), "case_id", "gold.cases")
    require(cases.keys() == registry.keys(), "gold.case_set")
    counts = Counter()
    result = {}
    for alias, case in registry.items():
        row = cases[alias]
        attempt = gold_attempt(row.get("attempt"), case)
        identity_fields = ("assessment_event_id", "attempt_id", "event_id", "attempt_event_id")
        identities = [r[k] for r in (row, attempt) for k in identity_fields if k in r]
        require(identities and all(x == case.attempt for x in identities), "gold.attempt_id")
        for scope in (row, attempt):
            if "operation_id" in scope:
                require(scope["operation_id"] == case.current["operation_id"], "gold.operation_id")
        focal = gold_targets(
            row.get("focal_targets"), case, focal=True, require_proof=require_proof
        )
        supplementary = gold_targets(
            row.get("supplementary_targets"), case, focal=False, require_proof=require_proof
        )
        require(
            not focal.keys() & supplementary.keys()
            and focal.keys() | supplementary.keys() == case.targets.keys(),
            "gold.target_partition",
        )
        direct = gold_direct(row.get("direct_current_classifications"), case)
        counts.update(
            {"focal": len(focal), "supplementary": len(supplementary), "direct": len(direct)}
        )
        result[alias] = {
            "attempt": attempt,
            "focal": focal,
            "supplementary": supplementary,
            "direct": direct,
        }
    require(counts == {"focal": 7, "supplementary": 14, "direct": 13}, "gold.registered_counts")
    return result, record


def ratio(num, den):
    return num / den if den else NA


def cell(expected, actual, *, supported=True, technical=False, missing_reason=None):
    state = (
        "unsupported"
        if not supported
        else "technical_abstention"
        if technical
        else "unproduced"
        if actual is None
        else "policy_review"
        if actual == "review_required"
        else "produced"
    )
    result = {"expected": expected, "state": state, "actual": actual if supported else None}
    if missing_reason and state in ("unproduced", "unsupported"):
        result["reason"] = missing_reason
    return result


def exact(rows, supported, positive=()):
    states = Counter(row["state"] for row in rows)
    eligible = [row for row in rows if row["expected"] is not None]
    produced = [row for row in eligible if row["state"] in ("produced", "policy_review")]
    matrix = {}
    for row in eligible:
        key = row["actual"] if row["state"] in ("produced", "policy_review") else row["state"]
        counts = matrix.setdefault(row["expected"], Counter())
        counts[key] += 1
    matches = sum(row["expected"] == row["actual"] for row in produced)
    return {
        "supported": supported,
        "registered": len(rows),
        "eligible": len(eligible),
        "not_eligible": len(rows) - len(eligible),
        "states": dict(states),
        "field_production": ratio(states["produced"] + states["policy_review"], len(rows))
        if supported
        else NA,
        "expected_positives": sum(row["expected"] in positive for row in rows),
        "unsupported_positives": sum(row["expected"] in positive for row in rows)
        if not supported
        else 0,
        "matches": matches if supported else NA,
        "accuracy": ratio(matches, len(eligible)) if supported else NA,
        "accuracy_when_produced": ratio(matches, len(produced)) if supported else NA,
        "confusion": matrix if supported else NA,
        "unproduced_positive": sum(
            row["expected"] in positive and row["state"] in ("unproduced", "technical_abstention")
            for row in rows
        )
        if supported
        else NA,
    }


def binary(rows, pos, negatives, supported, extra_fp=0):
    if not supported:
        return dict.fromkeys(("tp", "fp", "fn", "precision", "recall", "f1"), NA)
    eligible = [r for r in rows if r["expected"] in (*negatives, pos)]
    tp = sum(r["expected"] == pos and r["actual"] == pos for r in eligible)
    fp = sum(r["expected"] != pos and r["actual"] == pos for r in eligible) + extra_fp
    fn = sum(r["expected"] == pos and r["actual"] != pos for r in eligible)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "binary_noneligible": len(rows) - len(eligible),
        "positive_on_noneligible": sum(
            r["expected"] not in (*negatives, pos) and r["actual"] == pos for r in rows
        ),
    }


def risk_metrics(rows, supported):
    return exact(rows, supported, RISKS[:2]) | {
        positive: binary(rows, positive, tuple(x for x in RISKS[:3] if x != positive), supported)
        for positive in RISKS[:2]
    }


def no_uplift_expected(row):
    compatible = row.get("compatible")
    return row["expected"] == "no_uplift" or (
        compatible is not None and "no_uplift" in compatible and "recommend" not in compatible
    )


def actions(rows, extra_fp=0):
    report = exact(rows, True, ("recommend",))
    eligible = [r for r in rows if r["expected"] in ACTIONS[:2]]
    judged = [r for r in eligible if r["actual"] in ACTIONS[:2]]
    same = sum(r["expected"] == r["actual"] for r in judged)
    binary_rows = [r | {"expected": "no_uplift"} if no_uplift_expected(r) else r for r in rows]
    compatible = [r for r in rows if r.get("compatible") is not None]
    if compatible:
        emitted = [r for r in compatible if r["state"] in ("produced", "policy_review")]
        matches = sum(r["actual"] in r["compatible"] for r in emitted)
        report["compatibility"] = {
            "registered": len(compatible),
            "eligible": len(emitted),
            "matches": matches,
            "accuracy_when_produced": ratio(matches, len(emitted)),
        }
    report.update(
        {
            "uplift": binary(binary_rows, "recommend", ("no_uplift",), True, extra_fp=extra_fp),
            "non_review_gold_accuracy": ratio(same, len(eligible)),
            "non_review_gold_decided_accuracy": ratio(same, len(judged)),
            "policy_review_rate": ratio(
                sum(r["state"] == "policy_review" for r in rows), len(rows)
            ),
            "technical_abstention_rate": ratio(
                sum(r["state"] == "technical_abstention" for r in rows), len(rows)
            ),
            "unproduced_rate": ratio(sum(r["state"] == "unproduced" for r in rows), len(rows)),
            "uplift_on_review_gold": sum(
                r["expected"] == "review_required" and r["actual"] == "recommend" for r in rows
            ),
            "over_uplift_rate_on_no_uplift_gold": ratio(
                sum(no_uplift_expected(r) and r["actual"] == "recommend" for r in rows),
                sum(no_uplift_expected(r) for r in rows),
            ),
        }
    )
    return report


def date(value, code):
    try:
        result = datetime.fromisoformat(identifier(value, code))
    except ValueError as exc:
        raise ScoreError(code) from exc
    require(result.utcoffset() is not None, code)
    return result


def same_window(left, right):
    if left is None or right is None:
        return left is right
    return all(
        date(left[key], "fixed.proof.validity") == date(right[key], "gold.proof.validity")
        for key in ("starts_at", "ends_at")
    )


def full_candidate(finding, binding, case, target_id, attempt, snapshot, context):
    proof = finding.get("proof_evidence")
    if proof is None or not proof.get("proof_id"):
        return None, "missing_exact_proof"
    proof_id = proof["proof_id"]
    rule = finding.get("policy_rule")
    binding_proof = binding["proofs"][proof_id]
    descriptor = case.proofs[proof_id]
    chosen = [r for r in snapshot["rules"] if r.get("rule") == rule]
    if (
        "policy.publication" not in attempt.get("policy_evidence_ids", ())
        or len(chosen) != 1
        or chosen[0].get("reason", {}).get("provision") != finding["provision"]
        or chosen[0].get("proof") != proof.get("rule")
        or proof.get("rule") != descriptor["rule"]
    ):
        return None, "missing_or_inconsistent_scoped_policy"
    validity = proof.get("validity")
    if validity is None or not attempt.get("evaluated_at"):
        return None, "missing_proof_validity"
    validity = obj(validity, "fixed.proof.validity")
    start = date(validity.get("starts_at"), "fixed.proof.validity")
    end = date(validity.get("ends_at"), "fixed.proof.validity")
    time = date(attempt["evaluated_at"], "fixed.evaluated_at")
    if not start <= time < end:
        return None, "proof_outside_validity"
    typed = {key: set(proof[key]) for key in FULL_EVIDENCE}
    if any(None in refs for refs in typed.values()):
        return None, "unmapped_evidence"
    participants = ids(
        proof.get("participant_extent_ids"), "fixed.proof.participants", unmapped=True
    )
    sources = ids(proof.get("source_extent_ids"), "fixed.proof.sources", unmapped=True)
    counters = ids(
        proof.get("counterevidence_extent_ids"), "fixed.proof.counterevidence", unmapped=True
    )
    if None in participants | sources | counters:
        return None, "unmapped_occurrence"
    if (
        proof["participant_extent_ids"] != descriptor["premises"]
        or sources != participants
        or counters != set(descriptor["counterevidence_extent_ids"])
    ):
        return None, "inconsistent_occurrence"
    target = case.targets[target_id]
    refs = set().union(*typed.values())
    if not all(evidence_in_scope(case, target, descriptor, alias) for alias in refs - context):
        return None, "evidence_outside_target_proof"
    # Identity endpoints must be cited by this finding. A descriptor is a candidate definition.
    endpoints = binding_proof["join_endpoints"]
    identity = [
        binding["identity_assertions"][a] for a in typed["identity_assertion_ids"] - context
    ]
    if any(
        not any(
            row["event_id"] == e["event_id"]
            and row["extent_id"] == e["extent_id"]
            and row["entity"].get("entity_id") == uid(attempt["case_id"], "entity", e["entity_id"])
            for row in identity
        )
        for e in endpoints
    ):
        return None, "unreported_join_endpoints"
    dependencies = refs - typed["identity_assertion_ids"]
    if dependencies not in [set(group) for group in finding["alternatives"]]:
        return None, "no_single_cohesive_dependency_set"
    return {
        "proof_id": proof_id,
        "target_id": target_id,
        "provision": finding["provision"],
        "policy_rule": rule,
        "validity": validity,
        "premises": descriptor["premises"],
        "participant_extent_ids": proof["participant_extent_ids"],
        "source_extent_ids": sources,
        "counterevidence_extent_ids": counters,
        "join_endpoints": endpoints,
        "references": refs,
        "typed": typed,
    }, None


def exact_candidate(actual, gold, context):
    for key, value in gold.items():
        if key == "references":
            if actual[key] - context != value:
                return False
        elif key == "typed":
            if any(actual[key][k] - context != refs for k, refs in value.items()):
                return False
        elif key in ("evidence_ids", "context", "omissions") or key == "proof_id" and value is None:
            continue
        elif key == "validity":
            if not same_window(actual[key], value):
                return False
        elif key in ("source_extent_ids", "counterevidence_extent_ids"):
            if actual[key] != set(value):
                return False
        elif actual[key] != value:
            return False
    return True


def omissions_match_proof(omissions, case, target, proof_id):
    try:
        gold_omissions(omissions, case, target, proof_id)
    except ScoreError:
        return False
    return True


def target_evidence(expected, findings, arm, binding, case, target, attempt, snapshot, action):
    alternatives = expected["alternatives"]
    result = {
        "state": "unproduced" if alternatives or action == "recommend" else "not_required",
        "required": bool(alternatives),
        "citation_rows": 0,
        "cited_ids": 0,
        "exact": None,
        "reasons": [],
    }
    if arm != 5:
        result["state"] = "unsupported"
        result["reasons"] = [
            "citation_ids_without_scoped_proof_and_validity"
            if arm == 4
            else "full_policy_evidence_unavailable"
        ]
        if arm == 4:
            result["citation_rows"] = sum(f.get("proof_evidence") is not None for f in findings)
            result["cited_ids"] = sum(
                len(f["proof_evidence"]["evidence_ids"])
                for f in findings
                if f.get("proof_evidence") is not None
            )
        return result
    if not alternatives and action != "recommend":
        return result

    reasons = set()
    contexts_by_proof = defaultdict(set)
    for gold in alternatives:
        contexts_by_proof[gold.get("proof_id")].add(frozenset(gold["context"]))
    valid = defaultdict(list)
    for finding in findings:
        proof = finding.get("proof_evidence")
        if proof is not None:
            result["citation_rows"] += 1
        proof_id = proof.get("proof_id") if proof is not None else None
        contexts = contexts_by_proof[None] | contexts_by_proof[proof_id]
        if not contexts:
            contexts = {frozenset(expected["context"])}
        finding_reasons = set()
        cited = None
        for context in contexts:
            actual, reason = full_candidate(
                finding, binding, case, target, attempt, snapshot, context
            )
            if actual is None:
                finding_reasons.add(reason)
            else:
                valid[context].append(actual)
                cited = len(actual["references"])
        if cited is None:
            reasons.update(finding_reasons)
        else:
            result["cited_ids"] += cited
    if not valid:
        result["reasons"] = sorted(reasons) or ["missing_matched_finding"]
        return result
    if not alternatives:
        result["state"] = "cited_ungraded"
        return result

    # Required policy ledger references are not an attributed field of ProofAssessmentEvidence.
    comparable = [row for row in alternatives if not row["references"] & POLICY_IDS]
    if not comparable:
        result.update(state="unsupported", reasons=["gold_alternative_dimension_not_projected"])
        return result
    # Evaluate each alternative against intact findings backed by issued proofs.
    proof_counts = []
    for gold in comparable:
        context = frozenset(gold["context"])
        proof_counts.append(
            len(
                {
                    c["proof_id"]
                    for c in valid[context]
                    if exact_candidate(c, gold, context)
                    and omissions_match_proof(
                        gold.get("omissions", []), case, target, c["proof_id"]
                    )
                }
            )
        )
    ambiguous = "ambiguous_gold_alternative_proof"
    if 1 in proof_counts:
        result.update(state="match", exact=True)
        if any(count > 1 for count in proof_counts):
            result["reasons"] = [ambiguous]
        return result
    if len(comparable) != len(alternatives):
        reasons.add("gold_alternative_dimension_not_projected")
    if any(count > 1 for count in proof_counts):
        reasons.add(ambiguous)
        result["state"] = "ambiguous"
    if reasons:
        result["reasons"] = sorted(reasons)
    else:
        result.update(state="mismatch", exact=False)
    return result


def one_value(findings, field):
    # A sparse finding cannot resolve a disagreement or fill another finding's missing field.
    values = [row.get(field) for row in findings]
    if values and all(x == values[0] for x in values):
        return values[0]
    return None


def target_unit(row, expected, arm, total_failure, case, case_id, alias, run, binding, snapshot):
    status = row["status"]
    payload = {} if arm == 4 and (total_failure or status != "produced") else row
    action = payload.get("recommendation" if arm == 4 else "action")
    reason = row.get("reason") or ("missing_field" if status == "produced" else "not_produced")
    finding_gold = expected["finding"]
    findings = payload.get("findings") or []
    if "provision" in finding_gold:
        provision = finding_gold["provision"]
        findings = [f for f in findings if f["provision"] == provision]
    risk = payload.get("risk") if arm == 4 else one_value(findings, "risk")
    technical = total_failure or status == "technical_failure"
    fields = {
        key: cell(
            finding_gold.get(key),
            one_value(findings, key),
            supported=arm == 5
            or arm == 4
            and key in ("condition", "risk", "exposure", "inference_novelty", "recipient_novelty"),
            missing_reason="no_unambiguous_target_finding",
        )
        for key in FINDING_FIELDS
    }
    action_cell = cell(expected["action"], action, technical=technical, missing_reason=reason)
    if expected["compatible"] is not None:
        action_cell["compatible"] = expected["compatible"]
    grade = cell(
        expected["grade"] if expected["action"] == "recommend" else None,
        payload.get("recommended_grade") if action == "recommend" else None,
        missing_reason=reason,
    )
    return {
        "case_id": case_id,
        "attempt_id": case.attempt,
        "target_id": alias,
        "target_state": "technical_failure" if technical else status,
        "recorded_reason": row.get("reason"),
        "action": action_cell,
        "grade": grade,
        "risk": cell(
            expected["risk"],
            risk,
            supported=arm in (4, 5),
            missing_reason="no_unambiguous_target_risk" if arm == 5 else reason,
        ),
        "finding": fields,
        "evidence": target_evidence(
            expected,
            findings,
            arm,
            binding,
            case,
            alias,
            run["attempt"] | {"case_id": case_id},
            snapshot,
            action,
        ),
        "required_omissions_verified_in_inputs": len(expected["omissions"]),
    }


def attempt_gap_cell(out, expected, *, supported, technical):
    gap_gold, reported_gaps = expected["gaps"], out.get("gaps")
    scoped = [
        gap for gap in expected["scoped_gaps"] or [] if gap["required_engine_gap"] is not None
    ]
    gap_state = None
    if scoped and reported_gaps is not None:
        missing = [
            row
            for row in reported_gaps
            if row["check"] == "classification"
            and row["reason"] == "proof-classification-missing"
            and row["required"]
        ]
        outcomes = []
        for gap in scoped:
            extent_id = gap["omission"]["extent_id"]
            found = any(row.get("extent_id") == extent_id for row in missing)
            if not found and any(row.get("extent_id") is None for row in missing):
                outcomes.append(None)
            else:
                outcomes.append(found == gap["required_engine_gap"])
        if False in outcomes:
            gap_state = "mismatch"
        elif all(outcomes):
            gap_state = "match"
    elif gap_gold is not None and reported_gaps is not None:
        # A gold selector can match only one independently recorded gap.
        matches = [
            [
                i
                for i, row in enumerate(reported_gaps)
                if all(field in row and row[field] == value for field, value in gap.items())
            ]
            for gap in gap_gold
        ]
        unique = {group[0] for group in matches if len(group) == 1}
        gap_state = "match" if len(unique) == len(gap_gold) == len(reported_gaps) else "mismatch"
    return cell(
        "match" if gap_gold is not None or scoped else None,
        gap_state if not technical else None,
        supported=supported,
        technical=technical,
    )


def attempt_unit(run, expected, case, case_id, arm):
    out = run["attempt"]
    recommendations = {
        row["reason"]["provision"]: row["recommendation"]
        for row in out.get("clauses", ())
        if arm == 5
    }
    flow = out.get("flow")
    supported = arm in (4, 5)
    return {
        "case_id": case_id,
        "attempt_id": case.attempt,
        "recorded_status": run["status"],
        "risk": cell(expected["risk"], out.get("risk"), supported=supported),
        "coverage": cell(expected["coverage"], out.get("coverage"), supported=arm == 5),
        "flow": cell(expected["flow"], flow.get("decision") if flow else None, supported=arm == 5),
        "gaps": attempt_gap_cell(
            out, expected, supported=arm == 5, technical=run["status"] == "technical_failure"
        ),
        "required_gap_count": (
            sum(g["required"] for g in out["gaps"]) if arm == 5 and "gaps" in out else NA
        ),
        "clauses": {
            provision: {
                "condition": cell(
                    expected["clauses"][provision]["condition"],
                    out.get("conditions", {}).get(provision),
                    supported=supported,
                ),
                "recommendation": cell(
                    expected["clauses"][provision]["recommendation"],
                    recommendations.get(provision),
                    supported=arm == 5,
                ),
            }
            for provision in PROVISIONS
        },
        "diagnostic_codes": [d["code"] for d in run["diagnostics"] if "code" in d],
        "missing_field_count": len(run.get("missing_fields", ())),
    }


def direct_units(run, expected, case, case_id, arm):
    return [
        {
            "case_id": case_id,
            "attempt_id": case.attempt,
            "extent_id": extent,
            "kind": case.direct[extent],
            **{
                field: cell(
                    gold[field], run["direct"].get(extent, {}).get(field), supported=arm == 1
                )
                for field in ("grade", "status")
            },
        }
        for extent, gold in expected.items()
    ]


def evidence_metrics(units, arm):
    rows = [unit["evidence"] for unit in units]
    required = [r for r in rows if r["required"]]
    counts = Counter(r["state"] for r in required)
    comparable = counts["match"] + counts["mismatch"]
    return {
        "supported": arm == 5,
        "registered": len(rows),
        "required": len(required),
        "states_among_required": dict(counts),
        "citation_rows": sum(row["citation_rows"] for row in rows),
        "targets_with_citations": sum(row["cited_ids"] > 0 for row in rows),
        "comparison_coverage": ratio(comparable, len(required)) if arm == 5 else NA,
        "match_rate_all_required": ratio(counts["match"], len(required))
        if arm == 5 and len(required) > counts["unsupported"] + counts["ambiguous"]
        else NA,
        "match_rate_among_comparable": ratio(counts["match"], comparable),
        "reasons": dict(Counter(reason for row in required for reason in row["reasons"])),
    }


def target_metrics(units, arm, extra_fp=0):
    fields = {name: [row[name] for row in units] for name in ("action", "grade", "risk")}
    return {
        "action": actions(fields["action"], extra_fp),
        "recommended_grade": exact(fields["grade"], True),
        "risk": risk_metrics(fields["risk"], arm in (4, 5)),
        "finding": {
            name: exact(
                [row["finding"][name] for row in units],
                arm == 5
                or arm == 4
                and name
                in ("condition", "risk", "exposure", "inference_novelty", "recipient_novelty"),
            )
            for name in FINDING_FIELDS
        },
        "evidence": evidence_metrics(units, arm),
    }


def summarize(detail, arm):
    focal, supplementary, attempts, direct = (
        detail[key] for key in ("focal", "supplementary", "attempts", "direct")
    )
    uplift = [r for r in (*focal, *supplementary) if r["action"]["actual"] == "recommend"]
    over = [r for r in uplift if no_uplift_expected(r["action"])]
    scope_fp = sum(
        r["action"]["actual"] == "recommend" and no_uplift_expected(r["action"])
        for r in supplementary
    )
    condition_supported = arm in (4, 5)
    codes = Counter(code for row in attempts for code in row["diagnostic_codes"])
    return {
        "focal": target_metrics(focal, arm, scope_fp),
        "supplementary": target_metrics(supplementary, arm),
        "direct_current_classifications": {
            k: exact([r[k] for r in direct], arm == 1) for k in ("status", "grade")
        },
        "attempts": {
            "risk": risk_metrics([r["risk"] for r in attempts], condition_supported),
            "coverage": exact([r["coverage"] for r in attempts], arm == 5),
            "flow": exact([r["flow"] for r in attempts], arm == 5),
            "gaps": exact([r["gaps"] for r in attempts], arm == 5),
            "provisions": {
                p: {
                    "condition": exact(
                        [r["clauses"][p]["condition"] for r in attempts],
                        condition_supported,
                        ("met",),
                    ),
                    "met": binary(
                        [r["clauses"][p]["condition"] for r in attempts],
                        "met",
                        ("not_met",),
                        condition_supported,
                    ),
                    "recommendation": exact(
                        [r["clauses"][p]["recommendation"] for r in attempts], arm == 5
                    ),
                }
                for p in PROVISIONS
            },
            "recorded_states": dict(Counter(r["recorded_status"] for r in attempts)),
        },
        "over_uplift": {
            "all_recorded_uplifts": len(uplift),
            "unnecessary_uplifts": len(over),
            "wrong_location_fp_also_in_focal_precision": scope_fp,
            "over_all_recorded_uplifts": ratio(len(over), len(uplift)),
            "on_review_gold": sum(r["action"]["expected"] == "review_required" for r in uplift),
            "on_unscored_gold": sum(
                r["action"]["expected"] is None and "compatible" not in r["action"] for r in uplift
            ),
            "evidence_state_among_uplifts": dict(Counter(r["evidence"]["state"] for r in uplift)),
        },
        "diagnostic_counts": dict(codes),
        "timing_detection_turns": NA,
        "gap_resolution_rate": NA,
    }


def score(registry, gold, fixed, arm4):
    snapshot = obj(fixed.manifest["policy"].get("snapshot"), "fixed.policy.snapshot")
    array(snapshot.get("rules"), "fixed.policy.snapshot.rules")
    result = {}
    arm4_repeats = []
    for arm in (*FIXED_ARMS, 4):
        bundle = arm4 if arm == 4 else fixed
        repeat_reports = {}
        for repeat in REPEATS if arm == 4 else (1,):
            detail = {key: [] for key in ("focal", "supplementary", "attempts", "direct")}
            for case_id, case in registry.items():
                expected = gold[case_id]
                run = bundle.rows[case_id, arm, repeat]
                failure = (
                    run["status"] == "technical_failure"
                    and run.get("error_code") != "partial_output"
                )
                binding = bundle.bindings.get(case_id, {})
                for group in ("focal", "supplementary"):
                    detail[group].extend(
                        target_unit(
                            run["targets"][alias],
                            target,
                            arm,
                            failure,
                            case,
                            case_id,
                            alias,
                            run,
                            binding,
                            snapshot,
                        )
                        for alias, target in expected[group].items()
                    )
                detail["attempts"].append(
                    attempt_unit(run, expected["attempt"], case, case_id, arm)
                )
                detail["direct"].extend(direct_units(run, expected["direct"], case, case_id, arm))
            repeat_reports[str(repeat)] = {"metrics": summarize(detail, arm), "detail": detail}
            if arm == 4:
                arm4_repeats.append(detail)
        result[str(arm)] = {"repeats": repeat_reports}

    pooled = {
        key: [row for detail in arm4_repeats for row in detail[key]] for key in arm4_repeats[0]
    }
    result["4"]["pooled_case_repeat_counts"] = summarize(pooled, 4)
    repeat_metrics = [r["metrics"] for r in result["4"]["repeats"].values()]
    repeat_rates = {}
    for path in (
        ("focal", "action", "accuracy"),
        ("focal", "action", "uplift", "precision"),
        ("focal", "action", "uplift", "recall"),
        ("focal", "action", "uplift", "f1"),
        ("focal", "recommended_grade", "accuracy"),
        ("focal", "risk", "accuracy"),
    ):
        values = repeat_metrics
        for field in path:
            values = [value[field] for value in values]
        defined = [v for v in values if v != NA]
        repeat_rates[".".join(path)] = {
            "repeat_values": dict(zip(map(str, REPEATS), values, strict=True)),
            "defined_repeats": len(defined),
            "mean_defined_repeats": ratio(sum(defined), len(defined)),
        }
    result["4"]["repeat_rate_summary"] = repeat_rates
    return {
        "document_type": "fixed_pilot_scores",
        "schema_version": 1,
        "dataset_id": DATASET,
        "dataset_version": VERSION,
        "input_schema_version": 1,
        "registered_counts": {
            "cases": len(registry),
            "focal": 7,
            "supplementary": 14,
            "direct": 13,
        },
        "timing_detection_turns": NA,
        "independent_generalization_established": False,
        "arms": result,
    }


def canonical(value):
    return (
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")
        )
        + "\n"
    ).encode("utf-8")


def publish(directory, result, manifest):
    scores = canonical(result)
    data = canonical(manifest | {"artifacts": {"scores.json": file_record(scores)}})
    try:
        directory.mkdir(mode=0o700, exist_ok=False)
        for name, raw in (("scores.json", scores), (".manifest.pending", data)):
            with (directory / name).open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fchmod(stream.fileno(), 0o400)
                os.fsync(stream.fileno())
        pending = directory / ".manifest.pending"
        os.link(pending, directory / "manifest.json")
        pending.unlink()
    except OSError as exc:
        raise ScoreError("output.publish") from exc


def run(inputs, fixed_dir, arm4_dir, gold, output):
    paths = (fixed_dir.resolve(), arm4_dir.resolve())
    require(paths[0] != paths[1], "seals.must_be_separate")
    resolved_output = output.resolve()
    require(all(not resolved_output.is_relative_to(path) for path in paths), "output.inside_seal")
    require(not output.exists() and not output.is_symlink(), "output.already_exists")
    registry, inputs_record = load_registry(inputs)
    fixed_files = seal_files(fixed_dir, "fixed")
    arm4_files = seal_files(arm4_dir, "arm4")
    fixed = fixed_bundle(*fixed_files, registry)
    arm4 = arm4_bundle(*arm4_files, registry)
    for (case_id, arm, _), row in fixed.rows.items():
        validate_fixed_rows(registry[case_id], row, fixed.bindings.get(case_id, {}), arm)

    source = Path(__file__).resolve()
    policy_file = source.parents[1] / POLICY_SOURCE
    policy_record = file_record(read(policy_file, "policy.file"))
    require(
        policy_record["sha256"] == arm4.manifest["source_sha256"][POLICY_SOURCE],
        "policy.arm4_source_sha256",
    )
    rules_file = source.parents[2] / "docs/security-engine/phase-6-risk-assessment-pilot-scoring.md"
    scoring_policy = file_record(read(rules_file, "scoring_policy.file"))

    expected, gold_record = load_gold(gold, registry)
    result = score(registry, expected, fixed, arm4)
    publish(
        output,
        result,
        {
            "document_type": "fixed_pilot_scoring_manifest",
            "schema_version": 1,
            "dataset_id": DATASET,
            "dataset_version": VERSION,
            "inputs": inputs_record,
            "gold": gold_record,
            "bundles": {"fixed": fixed.record, "arm4": arm4.record},
            "scoring_code": file_record(read(source, "scoring_code.file")),
            "scoring_policy": scoring_policy,
            "synthetic_policy": POLICY | {"source": policy_record},
        },
    )
    print(
        f"scored cases={len(registry)} arms=5 "
        f"fixed_runs={len(fixed.rows)} arm4_runs={len(arm4.rows)}"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inputs", "fixed-seal", "arm4-seal", "gold", "output-dir"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        return run(args.inputs, args.fixed_seal, args.arm4_seal, args.gold, args.output_dir)
    except ScoreError as exc:
        print(f"scoring_error={exc}", file=sys.stderr)
        return 1
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, IndexError, OverflowError):
        # Never send malformed data or filesystem paths to a console.
        print("scoring_error=schema_or_io_error", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
