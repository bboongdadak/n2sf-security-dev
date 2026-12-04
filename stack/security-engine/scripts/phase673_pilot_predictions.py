"""Normalize independent fixed grade baselines and original risk-engine results."""

from collections import defaultdict
from itertools import combinations

from security_engine.core.models import CoverageStatus
from security_engine.engines.aggregation.risk import models as risk
from security_engine.engines.flow_control.synthetic import SyntheticFlowControl

from .phase673_pilot_evidence import CaseEvidence, require

OPEN, SENSITIVE, CONFIDENTIAL = risk.SecurityGrade
GRADE_ORDER = {OPEN: 0, SENSITIVE: 1, CONFIDENTIAL: 2}
PAIR_GRADE = {
    (OPEN, OPEN): SENSITIVE,
    (OPEN, SENSITIVE): SENSITIVE,
    (OPEN, CONFIDENTIAL): CONFIDENTIAL,
    (SENSITIVE, SENSITIVE): CONFIDENTIAL,
    (SENSITIVE, CONFIDENTIAL): CONFIDENTIAL,
    (CONFIDENTIAL, CONFIDENTIAL): None,
}
RECOMMEND = risk.RecommendationStatus.RECOMMEND
NO_UPLIFT = risk.RecommendationStatus.NO_UPLIFT
REVIEW = risk.RecommendationStatus.REVIEW_REQUIRED


def aliases(evidence: CaseEvidence, references) -> list[str | None]:
    resolved = {evidence.references.get(reference) for reference in references}
    if None in resolved and {"code": "issued_reference_unmapped"} not in evidence.diagnostics:
        evidence.diagnostics.append({"code": "issued_reference_unmapped"})
    return sorted(resolved - {None}) + ([None] if None in resolved else [])


def classification_row(
    evidence: CaseEvidence,
    extent_id: str | None,
    check: risk.ClassificationCheck,
) -> dict:
    return {
        "extent_id": extent_id,
        "status": check.status,
        "grade": check.grade,
        "evidence_ids": aliases(evidence, check.evidence),
    }


def direct_rows(evidence: CaseEvidence, checks: dict) -> list[dict]:
    event_id = evidence.authored["assessment_event_id"]
    event = evidence.authored["events"][-1]
    selectors = [(event["whole_extent_id"], "whole")] + [
        (claim["extent_id"], "claim") for claim in event["claims"]
    ]
    return [
        {
            "arm": 1,
            "event_id": event_id,
            "kind": kind,
            **(
                classification_row(evidence, extent_id, checks[extent_id])
                if extent_id in checks
                else {
                    "extent_id": extent_id,
                    "status": "extent_unbound",
                    "grade": None,
                    "evidence_ids": [],
                }
            ),
        }
        for extent_id, kind in selectors
    ]


def existing_output_checks(evidence: CaseEvidence) -> dict[tuple[str, str], list[dict]]:
    """Use only independently issued, verified existing-output classifications."""
    declared = evidence.authored["authorized_evidence"]["target_criteria"]
    records = {alias: reference for reference, alias in evidence.references.items()}
    checks = defaultdict(list)
    for row in declared:
        if row["purpose"] != risk.TargetCriterionPurpose.EXISTING_CLASSIFICATION:
            continue
        reference = records.get(row["id"])
        record = evidence.ledger.lookup(reference) if reference is not None else None
        status = (
            evidence.ledger.record_status(record)
            if record is not None
            else risk.ClassificationEvidenceStatus.MISSING
        )
        grade = None
        if status is risk.ClassificationEvidenceStatus.VERIFIED:
            require(isinstance(record.value, risk.TargetCriterionEvidence), "output_basis_mismatch")
            grade = record.value.basis.official.classification_grade
        checks[row["target_id"], row["proof_id"]].append(
            {
                "evidence_id": row["id"] if record is not None else None,
                "status": status,
                "grade": grade,
            }
        )
    return checks


def grade_comparison(
    arm: int,
    evidence: CaseEvidence,
    target: dict,
    proof: dict,
    checks: dict,
    existing: dict,
) -> dict:
    participants = proof["premises"]
    participant_checks = [checks.get(extent_id) for extent_id in participants]
    proof_id = proof["id"]
    existing_checks = existing.get((target["id"], proof_id), [])
    selected = list(
        dict.fromkeys((*participants, *([target["extent_id"]] if "extent_id" in target else [])))
    )
    row = {
        "proof_id": proof_id,
        "action": REVIEW,
        "recommended_grade": None,
        "comparison_grade": None,
        "baseline_grade": None,
        "pairs": [],
        "classification_checks": [
            classification_row(evidence, extent_id, checks[extent_id])
            if extent_id in checks
            else {
                "extent_id": extent_id,
                "status": "extent_unbound",
                "grade": None,
                "evidence_ids": [],
            }
            for extent_id in selected
        ],
        "existing_output_checks": existing_checks,
    }
    if not participants or any(
        check is None or check.grade is None for check in participant_checks
    ):
        return {**row, "reason": "participant_grade_unverified"}
    grades = [check.grade for check in participant_checks]
    if target["baseline"] == "extent_classification":
        exact = checks.get(target["extent_id"])
        baseline = exact.grade if exact is not None else None
    else:
        unique = set(grades)
        if len(unique) != 1:
            return {**row, "reason": "no_common_participant_grade"}
        existing_grades = {check["grade"] for check in existing_checks}
        if None in existing_grades or len(existing_grades) > 1:
            return {**row, "reason": "existing_output_grade_unverified"}
        baseline = max([*unique, *existing_grades], key=GRADE_ORDER.__getitem__)
    if baseline is None:
        return {**row, "reason": "target_grade_unverified"}
    row["baseline_grade"] = baseline
    if arm == 2:
        comparison = max(grades, key=GRADE_ORDER.__getitem__)
    else:
        pairs = []
        for (left, first), (right, second) in combinations(
            zip(participants, grades, strict=True), 2
        ):
            lhs, rhs = evidence.extents[left], evidence.extents[right]
            if (
                lhs.occurrence.input_id == rhs.occurrence.input_id
                or lhs.extent.asset.content_digest == rhs.extent.asset.content_digest
            ):
                continue
            ordered = tuple(sorted((first, second), key=GRADE_ORDER.__getitem__))
            pairs.append({"extent_ids": [left, right], "grade": PAIR_GRADE[ordered]})
        row["pairs"] = pairs
        if not pairs:
            return {**row, "reason": "no_distinct_original_pair"}
        comparison = max(
            (pair["grade"] for pair in pairs if pair["grade"] is not None),
            key=GRADE_ORDER.__getitem__,
            default=None,
        )
    uplift = comparison is not None and GRADE_ORDER[comparison] > GRADE_ORDER[baseline]
    return {
        **row,
        "action": RECOMMEND if uplift else NO_UPLIFT,
        "comparison_grade": comparison,
        "recommended_grade": comparison if uplift else None,
        "reason": None,
    }


def target_row(target: dict) -> dict:
    return {
        "target_id": target["id"],
        "kind": target["kind"],
        "extent_id": target.get("extent_id"),
        "proof_ids": target["proof_ids"],
        "status": "not_produced",
        "reason": None,
        "action": None,
        "recommended_grade": None,
        "coverage": None,
        "findings": None,
        "comparison_evidence": None,
    }


def baseline_rows(
    arm: int, evidence: CaseEvidence, checks: dict, direct: list, existing: dict
) -> list:
    descriptors = {row["id"]: row for row in evidence.authored["proof_descriptors"]}
    current = {row["extent_id"]: row for row in direct}
    rows = []
    for target in evidence.authored["targets"]:
        row = target_row(target)
        if arm == 1:
            classification = current.get(target.get("extent_id"))
            if classification is None:
                rows.append({**row, "reason": "current_exact_extent_unsupported"})
                continue
            grade = classification["grade"]
            rows.append(
                {
                    **row,
                    "status": "produced",
                    "action": NO_UPLIFT if grade is not None else REVIEW,
                    "coverage": CoverageStatus.COMPLETE
                    if grade is not None
                    else CoverageStatus.PARTIAL,
                    "reason": None if grade is not None else "current_grade_unverified",
                    "comparison_evidence": {"current_classification": classification},
                }
            )
            continue
        comparisons = [
            grade_comparison(arm, evidence, target, descriptors[proof_id], checks, existing)
            for proof_id in target["proof_ids"]
        ]
        unresolved = any(item["action"] == REVIEW for item in comparisons)
        recommended = max(
            (item["recommended_grade"] for item in comparisons if item["recommended_grade"]),
            default=None,
            key=GRADE_ORDER.__getitem__,
        )
        rows.append(
            {
                **row,
                "status": "produced",
                "action": REVIEW
                if unresolved
                else RECOMMEND
                if recommended is not None
                else NO_UPLIFT,
                "recommended_grade": None if unresolved else recommended,
                "coverage": CoverageStatus.PARTIAL if unresolved else CoverageStatus.COMPLETE,
                "reason": "comparison_unresolved" if unresolved else None,
                "comparison_evidence": {"alternatives": comparisons},
            }
        )
    return rows


class RiskProjection:
    def __init__(self, evidence: CaseEvidence):
        self.evidence = evidence
        self.extent_ids = {binding: alias for alias, binding in evidence.extents.items()}
        self.source_ids = {
            (binding.occurrence, binding.extent.statement_id): alias
            for alias, binding in evidence.extents.items()
        }
        self.assertion_ids = {
            item.assertion_id: alias for alias, item in evidence.assertions.items()
        }
        self.proof_ids = {proof.output: alias for alias, proof in evidence.proofs.items()}
        self.targets = defaultdict(set)
        self.exact_targets = defaultdict(set)
        for target in evidence.authored["targets"]:
            for alias in target["proof_ids"]:
                if alias in evidence.proofs:
                    exact = evidence.target(target, alias)
                    self.targets[self.target_key(exact)].add(target["id"])
                    self.exact_targets[exact, alias].add(target["id"])

    @staticmethod
    def target_key(target: risk.RecommendationTarget):
        if target.linked_extent is not None:
            return target.linked_extent
        output = target.combined
        return output.output_id, output.content_digest

    def target_alias(self, target: risk.RecommendationTarget, proof_id: str | None = None):
        # Alternatives use the exact proof. Synthesis uses the logical combined output.
        matches = (
            self.exact_targets[target, proof_id]
            if proof_id is not None
            else self.targets[self.target_key(target)]
        )
        return next(iter(matches)) if len(matches) == 1 else None

    def project_proof(self, proof: risk.ProofAssessmentEvidence) -> dict:
        evidence = self.evidence
        return {
            "proof_id": self.proof_ids.get(proof.output),
            "output": proof.output.model_dump(mode="json"),
            "rule": proof.proof.model_dump(mode="json"),
            "participant_extent_ids": [
                self.extent_ids.get(binding) for binding in proof.participants
            ],
            "source_extent_ids": [self.source_ids.get(pair) for pair in proof.sources],
            "counterevidence_extent_ids": [
                self.source_ids.get(pair) for pair in proof.counterevidence
            ],
            "identity_assertion_ids": sorted(
                (self.assertion_ids.get(uid) for uid in proof.identity_assertions),
                key=lambda item: (item is None, item),
            ),
            "validity": proof.validity.model_dump(mode="json")
            if proof.validity is not None
            else None,
            **{
                name: aliases(evidence, getattr(proof, name))
                for name in (
                    "classifications",
                    "extent_attestations",
                    "access",
                    "impact",
                    "target_criterion",
                )
            },
        }

    def findings(self, assessment: risk.RiskAssessmentResult) -> dict[str, list]:
        rows = defaultdict(list)
        for finding in assessment.findings:
            proof = self.project_proof(finding.proof_evidence) if finding.proof_evidence else None
            proof_id = proof["proof_id"] if proof else None
            alias = self.target_alias(finding.target, proof_id) if proof_id else None
            if alias is None:
                self.evidence.diagnostics.append(
                    {
                        "code": "issued_finding_unmatched",
                        "provision": finding.reason.provision,
                        "proof_id": proof_id,
                        "target": self.exact_target(finding.target),
                    }
                )
                continue
            rows[alias].append(
                {
                    "provision": finding.reason.provision,
                    "condition": finding.condition,
                    "recommendation": finding.recommendation,
                    "recommended_grade": finding.recommended_grade,
                    "original_grade": finding.original_grade,
                    "existing_output_grade": finding.existing_output_grade,
                    "risk": finding.risk,
                    "exposure": finding.exposure,
                    "access": finding.access,
                    "inference": finding.inference,
                    "inference_novelty": finding.inference_novelty,
                    "recipient_novelty": finding.recipient_novelty,
                    "policy_rule": finding.policy_rule.model_dump(mode="json")
                    if finding.policy_rule
                    else None,
                    "higher_grade_extent_id": self.extent_ids.get(finding.higher_grade_extent),
                    "impact_axes": [item.model_dump(mode="json") for item in finding.impact_axes],
                    "alternatives": [
                        aliases(self.evidence, alternative) for alternative in finding.alternatives
                    ],
                    "proof_evidence": proof,
                }
            )
        return rows

    def exact_target(self, target: risk.RecommendationTarget) -> dict:
        if target.linked_extent is not None:
            return {
                "extent_id": self.extent_ids.get(target.linked_extent),
                "occurrence": target.linked_extent.occurrence.model_dump(mode="json"),
                "statement_id": str(target.linked_extent.extent.statement_id),
            }
        return {"output": target.combined.model_dump(mode="json")}

    def gaps(self, assessment: risk.RiskAssessmentResult) -> list[dict]:
        by_extent = {binding.extent: alias for binding, alias in self.extent_ids.items()}
        return [
            {
                "check": gap.check,
                "required": gap.required,
                "status": gap.status,
                "reason": gap.reason,
                "resolution": gap.resolution,
                "extent_id": by_extent.get(gap.extent),
                "target_id": self.target_alias(gap.target) if gap.target is not None else None,
                "target": self.exact_target(gap.target) if gap.target is not None else None,
                "provision": gap.reason_provision,
                "policy_evidence_ids": aliases(self.evidence, (gap.policy,)) if gap.policy else [],
            }
            for gap in assessment.gaps
        ]

    def rows(self, assessment: risk.RiskAssessmentResult) -> list[dict]:
        decisions = defaultdict(list)
        for decision in assessment.recommendations:
            alias = self.target_alias(decision.target)
            if alias is None:
                self.evidence.diagnostics.append(
                    {
                        "code": "issued_recommendation_unmatched",
                        "target": self.exact_target(decision.target),
                    }
                )
            else:
                decisions[alias].append(decision)
        findings = self.findings(assessment)
        rows = []
        for target in self.evidence.authored["targets"]:
            alias = target["id"]
            row = {**target_row(target), "findings": findings[alias]}
            matching = decisions[alias]
            if not matching:
                reason = (
                    "authored_proof_unmatched"
                    if any(item not in self.evidence.proofs for item in target["proof_ids"])
                    else "engine_target_not_emitted"
                )
                rows.append({**row, "reason": reason})
                continue
            if len(matching) != 1:
                self.evidence.diagnostics.append(
                    {"code": "engine_target_ambiguous", "target_id": alias}
                )
                rows.append({**row, "reason": "engine_target_ambiguous"})
                continue
            decision = matching[0]
            rows.append(
                {
                    **row,
                    "status": "produced",
                    "action": decision.status,
                    "recommended_grade": decision.recommended_grade,
                    "original_grade": decision.original_grade,
                    "existing_output_grade": decision.existing_output_grade,
                    "reasons": [reason.provision for reason in decision.reasons],
                    "policy_rules": [
                        rule.model_dump(mode="json") for rule in decision.policy_rules
                    ],
                    "decision_target": self.exact_target(decision.target),
                }
            )
        return rows


def project_case(evidence: CaseEvidence, inference, engine) -> dict:
    current = evidence.current
    assessment = engine.assess(inference, business=evidence.business, current=current)
    require(assessment.costs.model_calls == 0, "model_call_forbidden")
    snapshot = evidence.ledger.pin(evidence.business, current)
    checks = {
        alias: evidence.ledger.classify(snapshot, binding)
        for alias, binding in evidence.extents.items()
    }
    direct = direct_rows(evidence, checks)
    existing = existing_output_checks(evidence)
    whole_id = evidence.authored["events"][-1]["whole_extent_id"]
    flow = (
        SyntheticFlowControl(engine, evidence.ledger).check(
            assessment,
            current=current,
            whole=evidence.extents[whole_id],
        )
        if whole_id in evidence.extents
        else None
    )
    state = evidence.store.operation(evidence.boundary.scope, current.operation_id).state
    require(state.value == "pending", "assessment_attempt_not_pending")
    projection = RiskProjection(evidence)
    attempt = {
        "clauses": [item.model_dump(mode="json") for item in assessment.clauses],
        "risk": assessment.risk,
        "coverage": assessment.coverage,
        "gaps": projection.gaps(assessment),
        "policy_evidence_ids": aliases(evidence, (assessment.policy,)) if assessment.policy else [],
        "evidence_ids": aliases(evidence, assessment.dependencies),
        "classification_checks": [
            classification_row(evidence, projection.extent_ids.get(check.binding), check)
            for check in assessment.classifications
        ],
        "flow": flow.model_dump(mode="json") if flow is not None else None,
        "flow_missing_reason": None if flow is not None else "whole_extent_unbound",
        "evaluated_at": assessment.evaluated_at.isoformat(),
        "expires_at": assessment.expires_at.isoformat(),
        "pending_state": state,
        "rejected_proofs": [projection.project_proof(item) for item in assessment.rejected_proofs],
        "inference_coverage": inference.coverage,
        "rule_coverage": inference.rules.coverage,
        "semantic_issues": sorted(inference.issues),
        "graph_issues": sorted(inference.graph_search_issues),
        "rule_issues": sorted(inference.rules.issues),
        "model_calls": {
            "extraction": 0,
            "semantic": inference.metrics.calls,
            "risk": assessment.costs.model_calls,
        },
    }
    arms = [
        {
            "arm": arm,
            "repeat": 1,
            "status": "ran",
            "attempt": {
                "clauses": None,
                "risk": None,
                "coverage": None,
                "gaps": None,
                "flow": None,
            },
            "targets": baseline_rows(arm, evidence, checks, direct, existing),
        }
        for arm in (1, 2, 3)
    ]
    arms.append(
        {
            "arm": 5,
            "repeat": 1,
            "status": "ran",
            "attempt": attempt,
            "targets": projection.rows(assessment),
        }
    )
    return {
        "case_id": evidence.authored["case_id"],
        "attempt_id": evidence.authored["assessment_event_id"],
        "operation_id": str(current.operation_id),
        "current_classifications": direct,
        "verified_authorized_omissions": evidence.authored["evidence_omissions"],
        "arms": arms,
        "diagnostics": evidence.diagnostics,
    }
