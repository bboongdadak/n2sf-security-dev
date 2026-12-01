import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    Entity,
    EntityMention,
    EntityReference,
    Identifier,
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


@pytest.fixture
def analysis():
    source = InputData(
        input_id=uuid4(),
        context=InputContext(request_id=uuid4(), direction=InputDirection.INPUT),
        text="  한e\u0301🙂  ",
    )
    evidence = SourceSpan(input_id=source.input_id, start=3, end=6)
    mention = EntityMention(mention_id=uuid4(), entity_type="project", source_span=evidence)
    entity = Entity(
        entity_id=uuid4(),
        entity_type="project",
        mention_ids=(mention.mention_id,),
        identifiers=(Identifier(namespace="sample-code", value="test-1"),),
    )
    extracted = Statement(
        statement_id=uuid4(),
        subject=EntityReference(entity_id=entity.entity_id),
        predicate="observation",
        object=LiteralValue(datatype=LiteralDatatype.STRING, value="sample observation"),
        polarity=StatementPolarity.NEGATIVE,
        certainty=StatementCertainty.UNCERTAIN,
        is_hypothetical=True,
        origin=StatementOrigin.EXTRACTED,
        source_spans=(evidence,),
    )
    return AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-analyzer"),
        status=AnalysisStatus.SUCCESS,
        mentions=(mention,),
        entities=(entity,),
        statements=(extracted,),
    )


def with_fields(model, **changes):
    return type(model).model_validate(model.model_dump() | changes)


def inferred_statement(base, *predecessors, **changes):
    return with_fields(
        base,
        statement_id=changes.pop("statement_id", uuid4()),
        origin=StatementOrigin.INFERRED,
        derived_from=predecessors,
        source_spans=(),
        **changes,
    )


def test_analysis_json_round_trip_with_both_object_types_and_forward_references(analysis):
    extracted = analysis.statements[0]
    other = Entity(entity_id=uuid4(), entity_type="inferred-project")
    inferred = inferred_statement(
        extracted, extracted.statement_id, object=EntityReference(entity_id=other.entity_id)
    )
    last = inferred_statement(inferred, inferred.statement_id, extracted.statement_id)
    tail = EntityMention(
        mention_id=uuid4(),
        entity_type="whitespace",
        source_span=SourceSpan(input_id=analysis.input.input_id, start=6, end=8),
    )
    result = with_fields(
        analysis,
        mentions=(*analysis.mentions, tail),
        entities=(*analysis.entities, other),
        statements=(last, inferred, extracted),
    )

    assert AnalysisResult.model_validate_json(result.model_dump_json()) == result
    wire = result.model_dump(mode="json")
    assert isinstance(wire["statements"], list)
    assert wire["statements"][0]["object"]["kind"] == "entity"
    assert wire["statements"][2]["object"]["kind"] == "literal"
    assert wire["statements"][2]["polarity"] == "negative"
    assert wire["statements"][2]["certainty"] == "uncertain"
    assert wire["statements"][2]["is_hypothetical"] is True
    assert wire["statements"][2]["derived_from"] == []
    mention_span = result.mentions[0].source_span
    assert result.input.text[mention_span.start : mention_span.end] == "e\u0301🙂"
    assert tail.source_span.end == len(result.input.text)
    assert result.input.text[tail.source_span.start : tail.source_span.end] == "  "


def test_analysis_loads_legacy_records_and_emits_current_schema_version(analysis):
    legacy_python = analysis.model_dump(exclude={"schema_version"})
    legacy_json = analysis.model_dump_json(exclude={"schema_version"})

    from_python = AnalysisResult.model_validate(legacy_python)
    from_json = AnalysisResult.model_validate_json(legacy_json)

    assert from_python == from_json == analysis
    assert from_json.schema_version == "1.0"
    assert json.loads(from_json.model_dump_json())["schema_version"] == "1.0"


@pytest.mark.parametrize("value", ["1", "2.0", " 1.0", 1.0, True, None])
def test_analysis_rejects_unsupported_explicit_schema_versions(analysis, value):
    with pytest.raises(ValidationError, match="schema_version"):
        with_fields(analysis, schema_version=value)
    with pytest.raises(ValidationError, match="schema_version"):
        wire = analysis.model_dump(mode="json") | {"schema_version": value}
        AnalysisResult.model_validate_json(json.dumps(wire))


def test_analysis_round_trips_extended_context_and_protects_its_repr(analysis):
    wire = analysis.model_dump(mode="json")
    wire["input"]["context"].update(
        organization_id="SYNTHETIC_ORGANIZATION",
        session_id="SYNTHETIC_SESSION",
        destination_id="SYNTHETIC_DESTINATION",
        received_at="2026-12-01T02:15:00.25+09:00",
    )
    wire["entities"][0]["identifiers"][0]["issuer"] = "SYNTHETIC_ISSUER"

    result = AnalysisResult.model_validate_json(json.dumps(wire))
    context = result.input.context

    assert context.organization_id == "SYNTHETIC_ORGANIZATION"
    assert context.session_id == "SYNTHETIC_SESSION"
    assert context.destination_id == "SYNTHETIC_DESTINATION"
    assert context.received_at == datetime(2026, 11, 30, 17, 15, 0, 250000, tzinfo=UTC)
    assert result.entities[0].identifiers[0].issuer == "SYNTHETIC_ISSUER"
    assert AnalysisResult.model_validate_json(result.model_dump_json()) == result
    assert "SYNTHETIC_" not in repr(result)
    assert "received_at" not in repr(context)


def test_status_distinguishes_empty_success_and_failed_analysis(analysis):
    fields = {"input": analysis.input, "metadata": analysis.metadata}
    success = AnalysisResult(**fields, status=AnalysisStatus.SUCCESS)
    failed = AnalysisResult(
        **fields, status=AnalysisStatus.FAILED, issues=(AnalysisIssueCode.PROCESSING_ERROR,)
    )
    partial = AnalysisResult(
        **fields,
        status=AnalysisStatus.PARTIAL,
        issues=(AnalysisIssueCode.INCOMPLETE,),
        mentions=analysis.mentions,
    )

    for result in (success, failed, partial):
        assert AnalysisResult.model_validate_json(result.model_dump_json()) == result
    assert success.statements == failed.statements == partial.statements == ()
    assert success.status is AnalysisStatus.SUCCESS
    assert failed.status is AnalysisStatus.FAILED
    assert partial.status is AnalysisStatus.PARTIAL


@pytest.mark.parametrize(
    ("status", "issues", "has_artifacts", "message"),
    [
        (AnalysisStatus.SUCCESS, (AnalysisIssueCode.INCOMPLETE,), True, "cannot have issues"),
        (AnalysisStatus.PARTIAL, (), True, "partial analysis requires issues and"),
        (
            AnalysisStatus.PARTIAL,
            (AnalysisIssueCode.INCOMPLETE,),
            False,
            "partial analysis requires issues and",
        ),
        (AnalysisStatus.FAILED, (), False, "failed analysis requires issues and"),
        (
            AnalysisStatus.FAILED,
            (AnalysisIssueCode.PROCESSING_ERROR,),
            True,
            "failed analysis requires issues and",
        ),
        (
            AnalysisStatus.PARTIAL,
            (AnalysisIssueCode.INCOMPLETE, AnalysisIssueCode.INCOMPLETE),
            True,
            "analysis issues must be unique",
        ),
    ],
)
def test_analysis_rejects_status_artifact_conflicts(
    analysis, status, issues, has_artifacts, message
):
    mentions = analysis.mentions if has_artifacts else ()
    with pytest.raises(ValidationError, match=message):
        AnalysisResult(
            input=analysis.input,
            metadata=analysis.metadata,
            status=status,
            issues=issues,
            mentions=mentions,
        )


@pytest.mark.parametrize("is_mention", [True, False], ids=["mention", "extracted-statement"])
@pytest.mark.parametrize("wrong_snapshot", [True, False], ids=["snapshot", "length"])
def test_analysis_rejects_source_spans_for_wrong_snapshot_or_past_text_end(
    analysis, is_mention, wrong_snapshot
):
    span = SourceSpan(
        input_id=uuid4() if wrong_snapshot else analysis.input.input_id,
        start=0,
        end=len(analysis.input.text) + (0 if wrong_snapshot else 1),
    )
    if is_mention:
        fields = {"mentions": (with_fields(analysis.mentions[0], source_span=span),)}
    else:
        fields = {"statements": (with_fields(analysis.statements[0], source_spans=(span,)),)}
    message = "refer to the analyzed input" if wrong_snapshot else "exceeds the analyzed text"

    with pytest.raises(ValidationError, match=message):
        with_fields(analysis, **fields)


def test_analysis_rejects_duplicate_ids_within_each_typed_collection(analysis):
    mention = analysis.mentions[0]
    entity = analysis.entities[0]
    statement = analysis.statements[0]

    with pytest.raises(ValidationError, match="analysis mention IDs must be unique"):
        with_fields(analysis, mentions=(mention, mention))
    with pytest.raises(ValidationError, match="analysis entity IDs must be unique"):
        with_fields(analysis, entities=(entity, with_fields(entity, mention_ids=())))
    with pytest.raises(ValidationError, match="analysis statement IDs must be unique"):
        with_fields(analysis, statements=(statement, statement))


def test_analysis_scopes_identifiers_to_typed_collections(analysis):
    shared_id = analysis.mentions[0].mention_id
    entity = with_fields(analysis.entities[0], entity_id=shared_id)
    statement = with_fields(
        analysis.statements[0],
        statement_id=shared_id,
        subject=EntityReference(entity_id=shared_id),
    )

    result = with_fields(analysis, entities=(entity,), statements=(statement,))

    assert result.statements[0].statement_id == shared_id
    assert result.entities[0].entity_id == shared_id
    assert result.mentions[0].mention_id == shared_id


def test_analysis_rejects_unresolved_and_multiply_linked_mentions(analysis):
    entity = analysis.entities[0]
    unknown_mention = with_fields(entity, mention_ids=(uuid4(),))
    multiply_linked = with_fields(entity, entity_id=uuid4())

    with pytest.raises(ValidationError, match="entity refers to a missing mention"):
        with_fields(analysis, entities=(unknown_mention,))
    with pytest.raises(ValidationError, match="linked to at most one entity"):
        with_fields(analysis, entities=(entity, multiply_linked))


@pytest.mark.parametrize("side", ["subject", "object"])
def test_analysis_requires_an_entity_for_each_statement_reference(analysis, side):
    statement = with_fields(analysis.statements[0], **{side: EntityReference(entity_id=uuid4())})

    with pytest.raises(ValidationError, match=f"statement {side} refers to a missing entity"):
        with_fields(analysis, statements=(statement,))


def test_partial_analysis_rejects_dangling_references(analysis):
    with pytest.raises(ValidationError, match="entity refers to a missing mention"):
        with_fields(
            analysis,
            status=AnalysisStatus.PARTIAL,
            issues=(AnalysisIssueCode.INVALID_DATA,),
            mentions=(),
        )


def test_extracted_statement_requires_only_unique_source_spans(analysis):
    extracted = analysis.statements[0]
    span = extracted.source_spans[0]
    with pytest.raises(ValidationError, match="extracted statements require source spans only"):
        with_fields(extracted, source_spans=())
    with pytest.raises(ValidationError, match="extracted statements require source spans only"):
        with_fields(extracted, derived_from=(uuid4(),))
    with pytest.raises(ValidationError, match="source spans must be unique"):
        with_fields(extracted, source_spans=(span, span))


def test_inferred_statement_requires_only_unique_external_statement_ids(analysis):
    extracted = analysis.statements[0]
    inferred = inferred_statement(extracted, extracted.statement_id)
    with pytest.raises(ValidationError, match="inferred statements require preceding"):
        with_fields(inferred, derived_from=())
    with pytest.raises(ValidationError, match="inferred statements require preceding"):
        with_fields(inferred, source_spans=extracted.source_spans)
    with pytest.raises(ValidationError, match="preceding statement IDs must be unique"):
        with_fields(inferred, derived_from=(extracted.statement_id, extracted.statement_id))
    with pytest.raises(ValidationError, match="cannot cite themselves"):
        with_fields(inferred, derived_from=(inferred.statement_id,))


def test_analysis_requires_every_predecessor_to_resolve(analysis):
    extracted = analysis.statements[0]
    inferred = inferred_statement(extracted, extracted.statement_id, uuid4())

    with pytest.raises(ValidationError, match="statement refers to a missing preceding statement"):
        with_fields(analysis, statements=(inferred, extracted))


def test_analysis_rejects_a_cycle_that_also_references_a_valid_extracted_statement(analysis):
    extracted = analysis.statements[0]
    first_id = uuid4()
    second = inferred_statement(extracted, first_id)
    first = inferred_statement(
        extracted,
        second.statement_id,
        extracted.statement_id,
        statement_id=first_id,
    )

    with pytest.raises(ValidationError, match="statement derivation must be acyclic"):
        with_fields(analysis, statements=(first, extracted, second))


def test_analysis_validates_long_derivation_chain_without_recursion(analysis):
    statements = [analysis.statements[0]]
    for _ in range(1200):
        statements.append(inferred_statement(statements[-1], statements[-1].statement_id))

    result = with_fields(analysis, statements=tuple(reversed(statements)))

    assert result.statements[0] == statements[-1]
    assert result.statements[-1] == statements[0]


def test_analysis_revalidates_modified_pydantic_instances(analysis):
    extracted = analysis.statements[0]
    forged = extracted.model_copy(update={"source_spans": ()})

    with pytest.raises(ValidationError, match="extracted statements require source spans only"):
        with_fields(analysis, statements=(forged,))

    invalid_analysis = analysis.model_copy(update={"mentions": ()})
    with pytest.raises(ValidationError, match="entity refers to a missing mention"):
        AnalysisResult.model_validate(invalid_analysis)
