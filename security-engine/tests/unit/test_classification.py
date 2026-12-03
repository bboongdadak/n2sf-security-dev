import json
from pathlib import Path
from unittest import TestCase
from uuid import uuid4

from pydantic import ValidationError
from test_extraction_analysis import EMPTY, analyze, entity

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    Entity,
    EntityMention,
    EntityReference,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
    LiteralValue,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationReason,
    ClassificationResult,
    EvidenceKind,
    PublicApproval,
    RawDetector,
    RawPatternRule,
    SecurityGrade,
    StatementRule,
    classify,
)

_ORGANIZATION_ID = "fictional-organization"
_CONTEXT_TEXT = "가상시스템의 예산은 100원이다."
_PUBLIC_TEXT = "가상기관의 안내 페이지입니다."
_KEY_HEADER = "-----BEGIN PRIVATE KEY-----"
_SYSTEM_IP = "192.0.2.46"
_SYSTEM_IP_TEXT = f"가상정보시스템의 IP 주소는 {_SYSTEM_IP}이다."
_REGISTERED_IP = "192.0.2.44"
_SYNTHETIC_BEARER = "test-only-N2SF-placeholder.000"
_PROTOTYPE_POLICY = Path(__file__).resolve().parents[2] / "policies/classification/prototype.json"


def _policy(**changes) -> ClassificationPolicy:
    defaults = {
        "policy_id": "test-policy",
        "version": "1.0",
        "organization_id": _ORGANIZATION_ID,
        "statement_rules": (
            StatementRule(
                rule_id="internal-budget",
                grade=SecurityGrade.S,
                predicate="budget",
                subject_type="information_system",
            ),
        ),
        "raw_rules": (
            RawPatternRule(
                rule_id="private-key",
                grade=SecurityGrade.C,
                detector=RawDetector.PRIVATE_KEY_HEADER,
            ),
        ),
        "public_approvals": (PublicApproval(rule_id="public-notice", text=_PUBLIC_TEXT),),
    }
    return ClassificationPolicy(**(defaults | changes))


def _analysis(
    text: str,
    *,
    status: AnalysisStatus = AnalysisStatus.SUCCESS,
    organization_id: str | None = _ORGANIZATION_ID,
    predicate: str | None = None,
    subject_type: str = "information_system",
    object_value: int | str = 100,
    polarity: StatementPolarity = StatementPolarity.POSITIVE,
    certainty: StatementCertainty = StatementCertainty.CERTAIN,
    is_hypothetical: bool = False,
) -> AnalysisResult:
    source = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(), direction=InputDirection.INPUT, organization_id=organization_id
        ),
        text=text,
    )
    entities = ()
    statements = ()
    if predicate is not None:
        entity = Entity(entity_id=uuid4(), entity_type=subject_type)
        datatype = (
            LiteralDatatype.INTEGER if isinstance(object_value, int) else LiteralDatatype.STRING
        )
        entities = (entity,)
        statements = (
            Statement(
                statement_id=uuid4(),
                subject=EntityReference(entity_id=entity.entity_id),
                predicate=predicate,
                object=LiteralValue(datatype=datatype, value=object_value),
                polarity=polarity,
                certainty=certainty,
                is_hypothetical=is_hypothetical,
                origin=StatementOrigin.EXTRACTED,
                source_spans=(SourceSpan(input_id=source.input_id, start=0, end=len(text)),),
            ),
        )
    issues = () if status is AnalysisStatus.SUCCESS else (AnalysisIssueCode.INCOMPLETE,)
    return AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-fixture"),
        status=status,
        issues=issues,
        entities=entities,
        statements=statements,
    )


class ClassificationTest(TestCase):
    def test_statement_grade_uses_validated_evidence(self):
        analysis = _analysis(_CONTEXT_TEXT, predicate="budget")

        result = classify(analysis, _policy())

        self.assertEqual(result.recommended_grade, SecurityGrade.S)
        self.assertFalse(result.review_required)
        self.assertEqual(result.reason_codes, (ClassificationReason.PROTECTIVE_RULE_MATCH,))
        self.assertEqual(result.input_id, analysis.input.input_id)
        self.assertEqual(result.analysis_id, analysis.metadata.analysis_id)
        self.assertEqual(result.policy_version, "1.0")
        (evidence,) = result.evidence
        self.assertEqual(evidence.kind, EvidenceKind.STATEMENT)
        self.assertEqual(evidence.rule_id, "internal-budget")
        self.assertEqual(evidence.statement_id, analysis.statements[0].statement_id)
        self.assertEqual(evidence.source_spans, analysis.statements[0].source_spans)
        serialized = result.model_dump_json()
        self.assertNotIn(_CONTEXT_TEXT, serialized)
        self.assertNotIn("가상시스템", serialized)
        self.assertEqual(ClassificationResult.model_validate_json(serialized), result)

    def test_exact_whole_input_approval_is_required_for_o(self):
        result = classify(_analysis(_PUBLIC_TEXT), _policy())

        self.assertEqual(result.recommended_grade, SecurityGrade.O)
        self.assertFalse(result.review_required)
        self.assertEqual(result.reason_codes, (ClassificationReason.EXPLICIT_PUBLIC_APPROVAL,))
        (evidence,) = result.evidence
        self.assertEqual(evidence.kind, EvidenceKind.PUBLIC_APPROVAL)
        self.assertEqual(evidence.source_spans[0].start, 0)
        self.assertEqual(evidence.source_spans[0].end, len(_PUBLIC_TEXT))
        for text in ("", "공개 승인", _PUBLIC_TEXT + " " + _CONTEXT_TEXT, _PUBLIC_TEXT + "\n"):
            with self.subTest(text=text):
                unknown = classify(_analysis(text), _policy())
                self.assertIsNone(unknown.recommended_grade)
                self.assertTrue(unknown.review_required)
                self.assertEqual(unknown.reason_codes, (ClassificationReason.NO_MATCH,))

    def test_policies_do_not_apply_to_another_or_unknown_organization(self):
        for organization_id in (None, "other-organization"):
            with self.subTest(organization_id=organization_id):
                analysis = _analysis(_KEY_HEADER, organization_id=organization_id)
                result = classify(analysis, _policy())
                self.assertIsNone(result.recommended_grade)
                self.assertTrue(result.review_required)
                self.assertEqual(result.reason_codes, (ClassificationReason.POLICY_SCOPE_MISMATCH,))
                self.assertEqual(result.evidence, ())

    def test_incomplete_results_retain_protective_grade_and_require_review(self):
        partial = _analysis(_CONTEXT_TEXT, status=AnalysisStatus.PARTIAL, predicate="budget")
        failed = _analysis(_KEY_HEADER, status=AnalysisStatus.FAILED)
        for analysis, grade in ((partial, SecurityGrade.S), (failed, SecurityGrade.C)):
            with self.subTest(status=analysis.status):
                result = classify(analysis, _policy())
                self.assertEqual(result.recommended_grade, grade)
                self.assertEqual(result.analysis_status, analysis.status)
                self.assertTrue(result.review_required)
                self.assertIn(ClassificationReason.ANALYSIS_INCOMPLETE, result.reason_codes)

    def test_incomplete_results_cannot_use_a_public_approval(self):
        partial = _analysis(_PUBLIC_TEXT, status=AnalysisStatus.PARTIAL, predicate="color")
        failed = _analysis(_PUBLIC_TEXT, status=AnalysisStatus.FAILED)
        for analysis in (partial, failed):
            with self.subTest(status=analysis.status):
                result = classify(analysis, _policy())
                self.assertIsNone(result.recommended_grade)
                self.assertTrue(result.review_required)
                self.assertEqual(result.evidence, ())

    def test_statement_selector_and_assertion_requirements(self):
        for overrides in (
            {"predicate": "color"},
            {"subject_type": "project"},
            {"polarity": StatementPolarity.NEGATIVE},
            {"certainty": StatementCertainty.UNCERTAIN},
            {"is_hypothetical": True},
        ):
            with self.subTest(overrides=overrides):
                settings = {"predicate": "budget"} | overrides
                result = classify(_analysis(_CONTEXT_TEXT, **settings), _policy())
                self.assertIsNone(result.recommended_grade)
                self.assertEqual(result.evidence, ())

    def test_inferred_statement_does_not_match_the_current_input_rule(self):
        original = _analysis(_CONTEXT_TEXT, predicate="color")
        (source,) = original.statements
        inferred = Statement(
            statement_id=uuid4(),
            subject=source.subject,
            predicate="budget",
            object=source.object,
            polarity=StatementPolarity.POSITIVE,
            certainty=StatementCertainty.CERTAIN,
            is_hypothetical=False,
            origin=StatementOrigin.INFERRED,
            derived_from=(source.statement_id,),
        )
        analysis = AnalysisResult(
            input=original.input,
            metadata=original.metadata,
            status=original.status,
            entities=original.entities,
            statements=(source, inferred),
        )

        result = classify(analysis, _policy())

        self.assertIsNone(result.recommended_grade)
        self.assertEqual(result.evidence, ())

    def test_highest_protective_grade_precedes_public_approval_and_keeps_offsets(self):
        text = _CONTEXT_TEXT + "\n" + _KEY_HEADER
        analysis = _analysis(text, predicate="budget")
        policy = _policy(public_approvals=(PublicApproval(rule_id="approved-text", text=text),))

        result = classify(analysis, policy)

        self.assertEqual(result.recommended_grade, SecurityGrade.C)
        self.assertEqual(
            tuple(item.grade for item in result.evidence), (SecurityGrade.S, SecurityGrade.C)
        )
        raw = result.evidence[1]
        self.assertEqual(raw.kind, EvidenceKind.RAW_PATTERN)
        self.assertIsNone(raw.statement_id)
        (span,) = raw.source_spans
        self.assertEqual(span.start, len(_CONTEXT_TEXT) + 1)
        self.assertEqual(span.end, len(text))
        self.assertEqual(text[span.start : span.end], _KEY_HEADER)
        self.assertNotIn(_KEY_HEADER, result.model_dump_json())

    def test_policy_rejects_duplicate_ids_and_selectors(self):
        existing = _policy().statement_rules[0]
        with self.assertRaises(ValidationError):
            _policy(public_approvals=(PublicApproval(rule_id=existing.rule_id, text=_PUBLIC_TEXT),))
        with self.assertRaises(ValidationError):
            _policy(
                statement_rules=(
                    existing,
                    StatementRule(
                        rule_id="conflicting",
                        grade=SecurityGrade.C,
                        predicate=existing.predicate,
                        subject_type=existing.subject_type,
                    ),
                )
            )

    def test_result_schema_rejects_grades_inconsistent_with_status_or_evidence(self):
        public = classify(_analysis(_PUBLIC_TEXT), _policy()).model_dump(mode="json")
        protective = classify(_analysis(_KEY_HEADER), _policy()).model_dump(mode="json")
        unknown = classify(_analysis("미확인 자료"), _policy()).model_dump(mode="json")
        cases = (
            (unknown | {"review_required": False}, "requires review"),
            (public | {"analysis_status": "failed"}, "requires review"),
            (
                public | {"analysis_status": "failed", "review_required": True},
                "requires complete analysis",
            ),
            (public | {"evidence": []}, "must match"),
            (public | {"evidence": public["evidence"] * 2}, "exactly one evidence item"),
            (protective | {"recommended_grade": "S"}, "must match"),
            (protective | {"recommended_grade": None, "review_required": True}, "must match"),
        )
        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValidationError, message):
                    ClassificationResult.model_validate_json(json.dumps(payload))

    def test_result_schema_rejects_evidence_disagreeing_with_its_kind(self):
        result = classify(_analysis(_CONTEXT_TEXT, predicate="budget"), _policy())
        payload = result.model_dump(mode="json")
        payload["evidence"][0]["statement_id"] = None
        with self.assertRaisesRegex(ValidationError, "statement IDs"):
            ClassificationResult.model_validate_json(json.dumps(payload))

        payload = result.model_dump(mode="json")
        payload["evidence"][0]["grade"] = "O"
        with self.assertRaisesRegex(ValidationError, "public approval evidence"):
            ClassificationResult.model_validate_json(json.dumps(payload))


class PrototypeClassificationPolicyTest(TestCase):
    def setUp(self) -> None:
        self.policy = ClassificationPolicy.model_validate_json(_PROTOTYPE_POLICY.read_bytes())

    def test_registered_employee_payroll_keeps_source_spans_without_disclosing_values(self):
        cases = (
            ("직원 가상모래의 월급은 3,200,000원이다.", "3,200,000원"),
            ("직원 가상모래의 월 급여는 320 만 원입니다", "320 만 원"),
            ("직원 가상모래의 급여는 3200000 원이다.", "3200000 원"),
            ("직원 가상모래의 이번 달 월급은 320만 원입니다.", "320만 원"),
            ("직원 가상모래의 기본급은 3,200,000원입니다.", "3,200,000원"),
            ("직원 가상모래의 월급은 320만 원 입니다.", "320만 원"),
        )
        for clause, amount in cases:
            with self.subTest(amount=amount):
                text = f"합성 인사기록\r\n  {clause}\t\r\n기록 끝"
                analysis = _analysis(
                    text,
                    status=AnalysisStatus.PARTIAL,
                    organization_id=self.policy.organization_id,
                    predicate="evaluation",
                )
                result = classify(analysis, self.policy)
                self.assertEqual(result.recommended_grade, SecurityGrade.S)
                self.assertTrue(result.review_required)
                (evidence,) = result.evidence
                self.assertEqual(evidence.kind, EvidenceKind.RAW_PATTERN)
                self.assertEqual(evidence.rule_id, "registered-employee-salary")
                (span,) = evidence.source_spans
                self.assertEqual(text[span.start : span.end], clause)
                payload = result.model_dump_json()
                self.assertNotIn("가상모래", payload)
                self.assertNotIn(amount, payload)

    def test_payroll_requires_the_registered_employee_and_a_complete_claim(self):
        for text in (
            "직원 가상바다의 월급은 3,200,000원이다.",
            "직원 가상모래빛의 월급은 3,200,000원이다.",
            "가상모래의 월급은 3,200,000원이다.",
            "부서 가상모래의 급여는 3,200,000원이다.",
            "직원 가상모래의 급여는 3,200,000원이 아니다.",
            "직원 가상모래의 급여는 3,200,000원이다?",
            "직원 가상모래의 급여는 3,200,000원이라고 가정한다.",
            "만약 직원 가상모래의 급여는 3,200,000원이다.",
            "직원 가상모래의 월급은 3,20,000원이다.",
            "직원 가상모래의 월급은 320만원이다. 라고 가정한다.",
            "직원 가상모래의\n월급은 3,200,000원이다.",
            "우리 조직의 평균 월급은 얼마인가요?",
            "3,200,000원입니다.",
            "직원 가상모래의 이번 달 월급은 320만 원이 아니다.",
            "직원 가상모래의 기본급은 320만 원이라고 가정한다.",
            "직원 가상바다의 이번 달 월급은 320만 원입니다.",
        ):
            with self.subTest(text=text):
                analysis = _analysis(text, organization_id=self.policy.organization_id)
                result = classify(analysis, self.policy)
                self.assertIsNone(result.recommended_grade)
                self.assertTrue(result.review_required)

    def test_payroll_cannot_override_protection_priority_or_apply_across_organizations(self):
        text = f"직원 가상모래의 월급은 3,200,000원이다.\n{_KEY_HEADER}"
        policy = self.policy.model_copy(
            update={"public_approvals": (PublicApproval(rule_id="notice", text=text),)}
        )
        protected = classify(_analysis(text, organization_id=policy.organization_id), policy)
        self.assertEqual(protected.recommended_grade, SecurityGrade.C)
        self.assertEqual(
            {item.rule_id for item in protected.evidence},
            {"private-key-header", "registered-employee-salary"},
        )
        self.assertIsNone(classify(_analysis(text), policy).recommended_grade)

    def test_payroll_registration_requires_unique_single_line_employee_names(self):
        for names in ((), (" 가상모래",), ("가상모래\n직원",), ("가상모래", "가상모래")):
            with self.subTest(names=names), self.assertRaises(ValidationError):
                RawPatternRule(
                    rule_id="payroll",
                    grade=SecurityGrade.S,
                    detector=RawDetector.REGISTERED_EMPLOYEE_SALARY,
                    registered_employee_names=names,
                )
        with self.assertRaises(ValidationError):
            RawPatternRule(
                rule_id="other-detector",
                grade=SecurityGrade.C,
                detector=RawDetector.PRIVATE_KEY_HEADER,
                registered_employee_names=("가상모래",),
            )

    def test_person_evaluation_uses_validated_core_extraction_and_registered_subject(self):
        for name, expected in (("가상모래", SecurityGrade.S), ("가상바다", None)):
            with self.subTest(name=name):
                text = f"{name}의 평가 결과는 A이다."
                extraction = {
                    **EMPTY,
                    "entities": [entity(name, "person")],
                    "attributes": [
                        {
                            "subject": name,
                            "predicate": "evaluation",
                            "value": "A",
                            "evidence": text,
                            "polarity": "positive",
                            "certainty": "certain",
                            "is_hypothetical": False,
                        }
                    ],
                }
                analysis, _, _ = analyze(text, extraction)
                (statement,) = analysis.statements
                self.assertEqual(statement.predicate, "evaluation")
                policy = self.policy.model_copy(
                    update={"organization_id": analysis.input.context.organization_id}
                )
                result = classify(analysis, policy)
                self.assertEqual(result.recommended_grade, expected)
                if expected is SecurityGrade.S:
                    (evidence,) = result.evidence
                    self.assertEqual(evidence.rule_id, "registered-person-evaluation")
                    self.assertEqual(evidence.statement_id, statement.statement_id)
                    self.assertNotIn(name, result.model_dump_json())
                else:
                    self.assertTrue(result.review_required)

    def test_person_evaluation_uses_linked_type_and_claim_status(self):
        cases = (
            ("가상모래의 인사 평가 결과는 A입니다.", "person", {}, SecurityGrade.S),
            ("가상모래의 평가 결과는 A이다.", "information_system", {}, None),
            (
                "가상모래의 평가 결과는 A가 아니다.",
                "person",
                {"polarity": StatementPolarity.NEGATIVE},
                None,
            ),
            (
                "가상모래의 평가 결과는 A일 수 있다.",
                "person",
                {"certainty": StatementCertainty.UNCERTAIN},
                None,
            ),
            (
                "가상모래의 평가 결과가 A라고 가정한다.",
                "person",
                {"is_hypothetical": True},
                None,
            ),
        )
        for text, subject_type, claim_status, expected in cases:
            with self.subTest(text=text, subject_type=subject_type):
                analysis = _analysis(
                    text,
                    organization_id=self.policy.organization_id,
                    subject_type=subject_type,
                    predicate="evaluation",
                    object_value="A",
                    **claim_status,
                )
                (subject,) = analysis.entities
                mention = EntityMention(
                    mention_id=uuid4(),
                    entity_type=subject_type,
                    source_span=SourceSpan(input_id=analysis.input.input_id, start=0, end=4),
                )
                linked = subject.model_copy(update={"mention_ids": (mention.mention_id,)})
                analysis = AnalysisResult(
                    input=analysis.input,
                    metadata=analysis.metadata,
                    status=analysis.status,
                    entities=(linked,),
                    mentions=(mention,),
                    statements=analysis.statements,
                )
                result = classify(analysis, self.policy)
                self.assertEqual(result.recommended_grade, expected)
                self.assertEqual(result.review_required, expected is None)
                if expected is SecurityGrade.S:
                    self.assertEqual(result.evidence[0].rule_id, "registered-person-evaluation")

    def test_system_schedule_uses_source_recovery_and_registered_subject(self):
        for system, expected in (("유리강 시스템", SecurityGrade.S), ("별빛 시스템", None)):
            with self.subTest(system=system):
                text = f"{system}의 정기 점검 일정은 2043년 11월 21일이다."
                analysis, _, _ = analyze(text, EMPTY)
                (statement,) = analysis.statements
                self.assertEqual(statement.predicate, "scheduled_for")
                policy = self.policy.model_copy(
                    update={"organization_id": analysis.input.context.organization_id}
                )
                result = classify(analysis, policy)
                self.assertEqual(result.recommended_grade, expected)
                if expected is SecurityGrade.S:
                    (evidence,) = result.evidence
                    self.assertEqual(evidence.rule_id, "registered-system-schedule")
                    self.assertEqual(evidence.statement_id, statement.statement_id)
                else:
                    self.assertTrue(result.review_required)
                    approved = policy.model_copy(
                        update={"public_approvals": (PublicApproval(rule_id="notice", text=text),)}
                    )
                    self.assertEqual(
                        classify(analysis, approved).recommended_grade, SecurityGrade.O
                    )

    def test_registered_name_must_be_linked_to_subject_within_claim_evidence(self):
        text = "가상모래\n가상바다의 평가 결과는 A이다."
        analysis = _analysis(
            text,
            organization_id=self.policy.organization_id,
            predicate="evaluation",
            subject_type="person",
            object_value="A",
        )
        mention = EntityMention(
            mention_id=uuid4(),
            entity_type="person",
            source_span=SourceSpan(input_id=analysis.input.input_id, start=0, end=len("가상모래")),
        )
        (subject,) = analysis.entities
        (statement,) = analysis.statements
        scoped = AnalysisResult(
            input=analysis.input,
            metadata=analysis.metadata,
            status=analysis.status,
            mentions=(mention,),
            entities=(subject.model_copy(update={"mention_ids": (mention.mention_id,)}),),
            statements=(
                statement.model_copy(
                    update={
                        "source_spans": (
                            SourceSpan(
                                input_id=analysis.input.input_id,
                                start=text.index("\n") + 1,
                                end=len(text),
                            ),
                        ),
                    }
                ),
            ),
        )
        self.assertIsNone(classify(scoped, self.policy).recommended_grade)

    def test_bearer_header_is_protected_without_model_evidence(self):
        text = f"요청 예시\r\n\tauthorization:\tBEARER {_SYNTHETIC_BEARER}\r\n다음 줄"
        analysis = _analysis(
            text, status=AnalysisStatus.FAILED, organization_id=self.policy.organization_id
        )
        result = classify(analysis, self.policy)
        self.assertEqual(result.recommended_grade, SecurityGrade.C)
        self.assertTrue(result.review_required)
        (evidence,) = result.evidence
        self.assertEqual(evidence.rule_id, "bearer-authorization-token")
        (span,) = evidence.source_spans
        self.assertEqual(text[span.start : span.end], _SYNTHETIC_BEARER)
        self.assertNotIn(_SYNTHETIC_BEARER, result.model_dump_json())

    def test_bearer_detector_requires_header_and_complete_token(self):
        for text in (
            _SYNTHETIC_BEARER,
            f"X-Authorization: Bearer {_SYNTHETIC_BEARER}",
            "Authorization: Bearer short",
            f"Authorization: Bearer {_SYNTHETIC_BEARER}!",
            f"Authorization: Bearer\n{_SYNTHETIC_BEARER}",
        ):
            with self.subTest(text=text):
                analysis = _analysis(text, organization_id=self.policy.organization_id)
                self.assertIsNone(classify(analysis, self.policy).recommended_grade)

    def test_subject_name_selector_requires_an_entity_type_and_unique_names(self):
        with self.assertRaises(ValidationError):
            StatementRule(
                rule_id="evaluation",
                grade=SecurityGrade.S,
                predicate="evaluation",
                subject_names=("가상모래",),
            )
        with self.assertRaises(ValidationError):
            StatementRule(
                rule_id="evaluation",
                grade=SecurityGrade.S,
                predicate="evaluation",
                subject_type="person",
                subject_names=("가상모래", "가상모래"),
            )

    def test_registered_ipv4_has_same_grade_across_conversation_forms(self):
        cases = (
            f"청포도시스템의 IP 주소는 {_REGISTERED_IP}이다.",
            f"청포도 IP가 {_REGISTERED_IP} 맞아?",
            f"청포도 IP가 {_REGISTERED_IP}인데 접속해서 확인해봐.",
            f"청포도 IP가 {_REGISTERED_IP}는 아니야.",
            f"IP:{_REGISTERED_IP}로 확인해봐.",
            f"IP는 {_REGISTERED_IP}.",
        )
        for text in cases:
            with self.subTest(text=text):
                analysis = _analysis(text, organization_id=self.policy.organization_id)
                result = classify(analysis, self.policy)

                self.assertEqual(result.recommended_grade, SecurityGrade.S)
                (evidence,) = result.evidence
                self.assertEqual(evidence.kind, EvidenceKind.RAW_PATTERN)
                self.assertEqual(evidence.rule_id, "registered-system-ip")
                self.assertIsNone(evidence.statement_id)
                (span,) = evidence.source_spans
                self.assertEqual(text[span.start : span.end], _REGISTERED_IP)
                self.assertNotIn(_REGISTERED_IP, result.model_dump_json())

    def test_unregistered_or_embedded_ipv4_does_not_match_registered_rule(self):
        cases = (
            f"{_SYSTEM_IP}로 확인해봐.",
            "청포도 IP가 192.0.2.45라고 가정해봐.",
            f"자산 ID는 {_REGISTERED_IP}.5야.",
            f"자산 ID는 X{_REGISTERED_IP}야.",
            f"자산 ID는 {_REGISTERED_IP}0이야.",
        )
        for text in cases:
            with self.subTest(text=text):
                analysis = _analysis(text, organization_id=self.policy.organization_id)
                result = classify(analysis, self.policy)

                self.assertIsNone(result.recommended_grade)
                self.assertTrue(result.review_required)
                self.assertEqual(result.evidence, ())

    def test_registered_ipv4_preserves_scope_review_and_protection_priority(self):
        text = f"청포도 IP가 {_REGISTERED_IP} 맞아?"
        base = _analysis(text, organization_id=self.policy.organization_id)
        partial = AnalysisResult(
            input=base.input,
            metadata=base.metadata,
            status=AnalysisStatus.PARTIAL,
            issues=(AnalysisIssueCode.INCOMPLETE,),
            entities=(Entity(entity_id=uuid4(), entity_type="ip_address"),),
        )
        result = classify(partial, self.policy)
        self.assertEqual(result.recommended_grade, SecurityGrade.S)
        self.assertTrue(result.review_required)
        self.assertIsNone(classify(_analysis(text), self.policy).recommended_grade)

        mixed = text + "\n" + _KEY_HEADER
        policy = self.policy.model_copy(
            update={"public_approvals": (PublicApproval(rule_id="approved", text=mixed),)}
        )
        result = classify(_analysis(mixed, organization_id=policy.organization_id), policy)
        self.assertEqual(result.recommended_grade, SecurityGrade.C)
        self.assertEqual(
            {item.rule_id for item in result.evidence},
            {"registered-system-ip", "private-key-header"},
        )

    def test_registered_ipv4_policy_rejects_missing_invalid_and_duplicate_addresses(self):
        for addresses in ((), ("192.0.2.999",), (_REGISTERED_IP, _REGISTERED_IP)):
            with self.subTest(addresses=addresses), self.assertRaises(ValidationError):
                RawPatternRule(
                    rule_id="registered",
                    grade=SecurityGrade.S,
                    detector=RawDetector.REGISTERED_IPV4,
                    registered_ipv4=addresses,
                )

    def test_protective_rules_match_synthetic_business_information(self):
        organization_id = self.policy.organization_id
        budget = "모의물결사업의 예산은 2만 원이다."
        cases = (
            (
                _analysis(_KEY_HEADER, organization_id=organization_id),
                SecurityGrade.C,
                "private-key-header",
            ),
            (
                _analysis(
                    _SYSTEM_IP_TEXT,
                    organization_id=organization_id,
                    predicate="ip_address",
                    object_value=_SYSTEM_IP,
                ),
                SecurityGrade.S,
                "internal-system-ip",
            ),
            (
                _analysis(
                    budget,
                    organization_id=organization_id,
                    predicate="budget",
                    subject_type="project",
                    object_value=20_000,
                ),
                SecurityGrade.S,
                "internal-project-budget",
            ),
        )
        for analysis, expected_grade, rule_id in cases:
            with self.subTest(rule_id=rule_id):
                result = classify(analysis, self.policy)
                self.assertEqual(result.recommended_grade, expected_grade)
                self.assertFalse(result.review_required)
                self.assertEqual(tuple(item.rule_id for item in result.evidence), (rule_id,))

    def test_partial_ip_without_system_statement_remains_unclassified(self):
        base = _analysis(_SYSTEM_IP_TEXT, organization_id=self.policy.organization_id)
        start = _SYSTEM_IP_TEXT.index(_SYSTEM_IP)
        mention = EntityMention(
            mention_id=uuid4(),
            entity_type="ip_address",
            source_span=SourceSpan(
                input_id=base.input.input_id, start=start, end=start + len(_SYSTEM_IP)
            ),
        )
        analysis = AnalysisResult(
            input=base.input,
            metadata=base.metadata,
            status=AnalysisStatus.PARTIAL,
            issues=(AnalysisIssueCode.INCOMPLETE,),
            mentions=(mention,),
            entities=(
                Entity(
                    entity_id=uuid4(), entity_type="ip_address", mention_ids=(mention.mention_id,)
                ),
            ),
        )

        result = classify(analysis, self.policy)

        self.assertIsNone(result.recommended_grade)
        self.assertEqual(result.analysis_status, AnalysisStatus.PARTIAL)
        self.assertTrue(result.review_required)
        self.assertEqual(
            result.reason_codes,
            (ClassificationReason.NO_MATCH, ClassificationReason.ANALYSIS_INCOMPLETE),
        )
        self.assertEqual(result.evidence, ())

    def test_partial_ip_with_system_statement_remains_sensitive(self):
        analysis = _analysis(
            _SYSTEM_IP_TEXT,
            organization_id=self.policy.organization_id,
            status=AnalysisStatus.PARTIAL,
            predicate="ip_address",
            object_value=_SYSTEM_IP,
        )

        result = classify(analysis, self.policy)

        self.assertEqual(result.recommended_grade, SecurityGrade.S)
        self.assertEqual(result.analysis_status, AnalysisStatus.PARTIAL)
        self.assertTrue(result.review_required)
        self.assertEqual(
            result.reason_codes,
            (ClassificationReason.PROTECTIVE_RULE_MATCH, ClassificationReason.ANALYSIS_INCOMPLETE),
        )
        (statement,) = analysis.statements
        (evidence,) = result.evidence
        self.assertEqual(evidence.rule_id, "internal-system-ip")
        self.assertEqual(evidence.statement_id, statement.statement_id)
        self.assertEqual(evidence.source_spans, statement.source_spans)

    def test_approved_notices_and_unconfirmed_text(self):
        self.assertTrue(self.policy.public_approvals)
        for approval in self.policy.public_approvals:
            with self.subTest(approval=approval.rule_id):
                organization_id = self.policy.organization_id
                approved = classify(
                    _analysis(approval.text, organization_id=organization_id), self.policy
                )
                changed = classify(
                    _analysis(
                        approval.text + " 추가 확인 중입니다.", organization_id=organization_id
                    ),
                    self.policy,
                )
                mixed = classify(
                    _analysis(approval.text + "\n" + _KEY_HEADER, organization_id=organization_id),
                    self.policy,
                )
                self.assertEqual(approved.recommended_grade, SecurityGrade.O)
                self.assertFalse(approved.review_required)
                self.assertIsNone(changed.recommended_grade)
                self.assertTrue(changed.review_required)
                self.assertEqual(mixed.recommended_grade, SecurityGrade.C)
                self.assertEqual(
                    tuple(item.rule_id for item in mixed.evidence), ("private-key-header",)
                )

    def test_partial_budget_keeps_evidence_and_requests_review(self):
        analysis = _analysis(
            "모의물결사업의 예산은 2만 원이다.",
            organization_id=self.policy.organization_id,
            status=AnalysisStatus.PARTIAL,
            predicate="budget",
            subject_type="project",
            object_value=20_000,
        )

        result = classify(analysis, self.policy)

        self.assertEqual(result.recommended_grade, SecurityGrade.S)
        self.assertEqual(result.analysis_status, AnalysisStatus.PARTIAL)
        self.assertTrue(result.review_required)
        self.assertEqual(
            tuple(item.rule_id for item in result.evidence), ("internal-project-budget",)
        )

    def test_budget_protection_takes_priority_over_public_approval(self):
        approved_notice = "모의물결사업의 확정 예산은 2만 원입니다."
        approval = PublicApproval(rule_id="public-budget-notice", text=approved_notice)
        policy = ClassificationPolicy.model_validate(
            self.policy.model_dump()
            | {"public_approvals": (*self.policy.public_approvals, approval)}
        )
        cases = (
            (
                "internal",
                "모의물결사업의 내부 검토 예산은 2만 원입니다.",
                AnalysisStatus.SUCCESS,
                SecurityGrade.S,
            ),
            ("approved", approved_notice, AnalysisStatus.SUCCESS, SecurityGrade.S),
            (
                "modified",
                approved_notice + " 추가 내용입니다.",
                AnalysisStatus.SUCCESS,
                SecurityGrade.S,
            ),
            ("partial", approved_notice, AnalysisStatus.PARTIAL, SecurityGrade.S),
            (
                "mixed",
                approved_notice + "\n" + _KEY_HEADER,
                AnalysisStatus.SUCCESS,
                SecurityGrade.C,
            ),
        )
        for name, text, status, grade in cases:
            with self.subTest(case=name):
                analysis = _analysis(
                    text,
                    organization_id=policy.organization_id,
                    status=status,
                    predicate="budget",
                    subject_type="project",
                    object_value=20_000,
                )
                result = classify(analysis, policy)
                self.assertEqual(result.recommended_grade, grade)
                self.assertEqual(result.analysis_status, status)
                self.assertEqual(result.review_required, status is AnalysisStatus.PARTIAL)
                self.assertEqual(result.reason_codes[0], ClassificationReason.PROTECTIVE_RULE_MATCH)
                rule_ids = ("internal-project-budget",)
                if grade is SecurityGrade.C:
                    rule_ids += ("private-key-header",)
                self.assertEqual(tuple(item.rule_id for item in result.evidence), rule_ids)
