import json
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from uuid import uuid4

import pytest
from pydantic import ValidationError

from security_engine.core import models
from security_engine.core.models import (
    BaseSchema,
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


def test_common_model_exports():
    schema_names = {
        "AnalysisMetadata",
        "AnalysisResult",
        "BaseSchema",
        "CanonicalEntity",
        "CrossInputEntityReference",
        "Entity",
        "EntityMention",
        "EntityReference",
        "EntityResolutionResult",
        "EntityResolutionView",
        "EvidenceReference",
        "EvidenceSnapshot",
        "EvidenceStoreLimits",
        "ExposureEvent",
        "ExposureReceipt",
        "ExposureRecord",
        "Identifier",
        "IdentifierAssertionReference",
        "IdentifierNamespace",
        "IdentityAuthoritySnapshot",
        "IdentityLink",
        "IdentityRevalidation",
        "IdentityStatementReference",
        "IdentitySupport",
        "InputContext",
        "InputData",
        "LiteralValue",
        "MentionEvidenceReference",
        "PendingExposure",
        "Reservation",
        "ResolvedEntityEvidence",
        "ResolvedEvidence",
        "ScopeKey",
        "SnapshotToken",
        "SourceSpan",
        "Statement",
        "VerifiedIdentifier",
    }
    enum_names = {
        "AnalysisIssueCode",
        "AnalysisStatus",
        "CoverageIssue",
        "CoverageStatus",
        "EntityEvidenceKind",
        "ExposureState",
        "IdentityInvalidationReason",
        "IdentityIssue",
        "IdentityLinkStatus",
        "IdentityReason",
        "InputDirection",
        "LiteralDatatype",
        "StatementCertainty",
        "StatementOrigin",
        "StatementPolarity",
    }
    assert set(models.__all__) == schema_names | enum_names
    assert all(issubclass(getattr(models, name), BaseSchema) for name in schema_names)


@pytest.mark.parametrize("direction", list(InputDirection))
@pytest.mark.parametrize("original", ["", "  한e\u0301🙂  "])
def test_input_retains_source_text_through_json(direction, original):
    context = InputContext(request_id=uuid4(), direction=direction)
    source = InputData(input_id=uuid4(), context=context, text=original)

    decoded = InputData.model_validate_json(source.model_dump_json())

    assert decoded == source
    assert decoded.text == original
    assert source.model_dump(mode="json")["context"] == {
        "request_id": str(context.request_id),
        "direction": direction.value,
        "principal_id": None,
    }


@pytest.mark.parametrize("include_null_fields", [False, True])
def test_context_keeps_old_payload_shape(include_null_fields):
    python_payload = {"request_id": uuid4(), "direction": InputDirection.INPUT}
    json_payload = {"request_id": str(python_payload["request_id"]), "direction": "input"}
    if include_null_fields:
        optional_fields = dict.fromkeys(
            ("organization_id", "session_id", "destination_id", "received_at")
        )
        python_payload.update(optional_fields)
        json_payload.update(optional_fields)

    context = InputContext.model_validate(python_payload)

    assert InputContext.model_validate_json(json.dumps(json_payload)) == context
    assert context.organization_id is context.session_id is context.destination_id is None
    assert context.received_at is None
    assert context.model_dump() == {
        "request_id": python_payload["request_id"],
        "direction": InputDirection.INPUT,
        "principal_id": None,
    }


@pytest.mark.parametrize("field", ["organization_id", "session_id", "destination_id", "issuer"])
@pytest.mark.parametrize("value", [7, "", " sample ", "\ud800"])
def test_context_and_issuer_reject_invalid_opaque_identifiers(field, value):
    if field == "issuer":
        model = Identifier
        python_payload = {"namespace": "sample-code", "value": "sample-id"}
        json_payload = python_payload
    else:
        model = InputContext
        request_id = uuid4()
        python_payload = {"request_id": request_id, "direction": InputDirection.INPUT}
        json_payload = {"request_id": str(request_id), "direction": "input"}

    with pytest.raises(ValidationError):
        model.model_validate(python_payload | {field: value})
    with pytest.raises(ValidationError):
        model.model_validate_json(json.dumps(json_payload | {field: value}))


def test_context_normalizes_python_timezone_with_a_seconds_offset():
    offset = timezone(timedelta(hours=9, seconds=17))
    context = InputContext(
        request_id=uuid4(),
        direction=InputDirection.INPUT,
        received_at=datetime(2026, 12, 1, 1, 0, 0, 123456, tzinfo=offset),
    )

    assert context.received_at == datetime(2026, 11, 30, 15, 59, 43, 123456, tzinfo=UTC)
    assert context.received_at.tzinfo is UTC
    assert context.model_dump(mode="json")["received_at"] == "2026-11-30T15:59:43.123456Z"
    assert InputContext.model_validate_json(context.model_dump_json()) == context


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        ("0001-01-01T00:00:00Z", datetime.min),
        ("9999-12-31T23:59:59.999999Z", datetime.max),
    ],
)
def test_context_round_trips_at_utc_datetime_boundaries(timestamp, expected):
    payload = {"request_id": str(uuid4()), "direction": "input", "received_at": timestamp}

    context = InputContext.model_validate_json(json.dumps(payload))

    assert context.received_at == expected.replace(tzinfo=UTC)
    assert context.model_dump(mode="json")["received_at"] == timestamp
    assert InputContext.model_validate_json(context.model_dump_json()) == context


@pytest.mark.parametrize(
    "value",
    [
        datetime(2026, 12, 1),
        "2026-12-01T00:00:00Z",
        1796083200,
        datetime.min.replace(tzinfo=timezone(timedelta(minutes=1))),
        datetime.max.replace(tzinfo=timezone(timedelta(minutes=-1))),
    ],
)
def test_context_rejects_invalid_python_timestamps(value):
    with pytest.raises(ValidationError):
        InputContext(request_id=uuid4(), direction=InputDirection.INPUT, received_at=value)


@pytest.mark.parametrize(
    "value",
    [
        1796083200,
        "1796083200",
        "2026-12-01",
        "2026-12-01T00:00:00",
        "2026-12-01T00:00:00+0900",
        "2026-12-01T00:00:00+24:00",
        "2026-12-01T00:00:00-00:60",
        "2026-12-01T00:00:00.1234567Z",
        "2026-02-29T00:00:00Z",
        "0001-01-01T00:00:00+00:01",
        "9999-12-31T23:59:59.999999-00:01",
    ],
)
def test_context_rejects_invalid_json_timestamps(value):
    payload = {"request_id": str(uuid4()), "direction": "input", "received_at": value}

    with pytest.raises(ValidationError):
        InputContext.model_validate_json(json.dumps(payload))


@pytest.mark.parametrize(
    ("timestamp", "message"),
    [
        ("SYNTHETIC_TIMESTAMP_CANARY", "received_at must be an ISO timestamp with a timezone"),
        ("2026-02-29T00:00:00Z", "received_at must be a valid timestamp"),
        ("0001-01-01T00:00:00+00:01", "received_at must be representable in UTC"),
    ],
)
def test_context_timestamp_validation_error_hides_the_input(timestamp, message):
    payload = {"request_id": str(uuid4()), "direction": "input", "received_at": timestamp}

    with pytest.raises(ValidationError, match=message) as error:
        InputContext.model_validate_json(json.dumps(payload))

    assert timestamp not in str(error.value)


def test_required_unknown_and_python_only_types():
    request_id = uuid4()
    with pytest.raises(ValidationError, match="Field required"):
        InputContext.model_validate({"request_id": request_id})
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        InputContext.model_validate(
            {"request_id": request_id, "direction": InputDirection.INPUT, "extra": True}
        )
    with pytest.raises(ValidationError, match="instance of UUID"):
        InputContext.model_validate(
            {"request_id": str(request_id), "direction": InputDirection.INPUT}
        )
    with pytest.raises(ValidationError, match="instance of InputDirection"):
        InputContext.model_validate({"request_id": request_id, "direction": "input"})
    with pytest.raises(ValidationError, match="valid string"):
        InputData(
            input_id=uuid4(),
            context=InputContext(request_id=request_id, direction=InputDirection.INPUT),
            text=12,
        )


def test_source_span_supports_standalone_json_at_offset_limit():
    span = SourceSpan(input_id=uuid4(), start=2**63 - 2, end=2**63 - 1)

    assert SourceSpan.model_validate_json(span.model_dump_json()) == span


@pytest.mark.parametrize(
    ("start", "end"),
    [(-1, 1), (0, 0), (1, 1), (2, 1), (1, 2**63), (2**63, 2**63 + 1), (True, 2), (0, 1.0)],
)
def test_source_span_rejects_invalid_offsets(start, end):
    with pytest.raises(ValidationError):
        SourceSpan(input_id=uuid4(), start=start, end=end)


@pytest.mark.parametrize("value", ["", " ", " surrounding", "surrounding\t"])
def test_identifier_rejects_blank_or_untrimmed_text(value):
    with pytest.raises(ValidationError, match="nonblank"):
        Identifier(namespace="synthetic-namespace", value=value)


def test_lone_surrogates_are_rejected_in_free_text_and_literals():
    surrogate = "\ud800"
    with pytest.raises(ValidationError, match="UTF-8"):
        InputData(
            input_id=uuid4(),
            context=InputContext(request_id=uuid4(), direction=InputDirection.INPUT),
            text=surrogate,
        )
    with pytest.raises(ValidationError, match="UTF-8"):
        Identifier(namespace=surrogate, value="synthetic-identifier")
    with pytest.raises(ValidationError, match="UTF-8"):
        LiteralValue(datatype=LiteralDatatype.STRING, value=surrogate)
    with pytest.raises(ValidationError, match="Invalid JSON"):
        LiteralValue.model_validate_json(r'{"datatype": "string", "value": "\ud800"}')


@pytest.mark.parametrize(
    ("datatype", "value"),
    [
        (LiteralDatatype.STRING, ""),
        (LiteralDatatype.STRING, "  e\u0301🙂  "),
        (LiteralDatatype.INTEGER, 1),
        (LiteralDatatype.FLOAT, 1.0),
        (LiteralDatatype.BOOLEAN, True),
    ],
)
def test_literal_scalar_types_survive_python_and_json(datatype, value):
    literal = LiteralValue(datatype=datatype, value=value)
    decoded = LiteralValue.model_validate_json(literal.model_dump_json())

    assert decoded == literal
    assert type(decoded.value) is type(value)


@pytest.mark.parametrize(
    ("number_token", "datatype", "expected_type"),
    [("1", "integer", int), ("1.0", "float", float), ("1e0", "float", float)],
)
def test_json_number_tokens_select_int_or_float(number_token, datatype, expected_type):
    decoded = LiteralValue.model_validate_json(
        f'{{"datatype": "{datatype}", "value": {number_token}}}'
    )

    assert type(decoded.value) is expected_type
    assert decoded.value == 1


@pytest.mark.parametrize(
    ("datatype", "value"),
    [
        (LiteralDatatype.STRING, None),
        (LiteralDatatype.STRING, ["synthetic-text"]),
        (LiteralDatatype.BOOLEAN, {}),
        (LiteralDatatype.INTEGER, True),
        (LiteralDatatype.INTEGER, "1"),
        (LiteralDatatype.INTEGER, 1.0),
        (LiteralDatatype.BOOLEAN, 1),
        (LiteralDatatype.FLOAT, 1),
        (LiteralDatatype.FLOAT, Decimal("1.0")),
        (LiteralDatatype.FLOAT, float("nan")),
        (LiteralDatatype.FLOAT, float("inf")),
        (LiteralDatatype.FLOAT, float("-inf")),
    ],
)
def test_python_literal_rejects_mismatched_and_nonfinite_values(datatype, value):
    with pytest.raises(ValidationError):
        LiteralValue(datatype=datatype, value=value)


@pytest.mark.parametrize(
    ("datatype", "token"),
    [
        ("float", "1"),
        ("integer", "1.0"),
        ("float", "1e1000"),
        ("float", "NaN"),
        ("float", "Infinity"),
        ("float", "-Infinity"),
        ("string", "null"),
        ("string", "[]"),
        ("string", "{}"),
    ],
)
def test_json_literal_rejects_mismatched_and_nonfinite_values(datatype, token):
    with pytest.raises(ValidationError):
        LiteralValue.model_validate_json(f'{{"datatype": "{datatype}", "value": {token}}}')


@pytest.mark.parametrize("sign", [1, -1])
def test_json_integer_boundary(sign):
    limit = 10**4300
    literal = LiteralValue(datatype=LiteralDatatype.INTEGER, value=sign * (limit - 1))

    assert LiteralValue.model_validate_json(literal.model_dump_json()) == literal
    with pytest.raises(ValidationError, match="at most 4300 decimal digits"):
        LiteralValue(datatype=LiteralDatatype.INTEGER, value=sign * limit)
    too_long_number = f"{'-' if sign < 0 else ''}1{'0' * 4300}"
    with pytest.raises(ValidationError):
        LiteralValue.model_validate_json(f'{{"datatype": "integer", "value": {too_long_number}}}')


def test_duplicate_entity_mentions_and_identifiers_are_rejected():
    identifier = Identifier(namespace="synthetic-key", value="synthetic-value")
    mention_id = uuid4()
    with pytest.raises(ValidationError, match="mention IDs must be unique"):
        Entity(entity_id=uuid4(), entity_type="project", mention_ids=(mention_id, mention_id))
    with pytest.raises(ValidationError, match="identifiers must be unique"):
        Entity(entity_id=uuid4(), entity_type="project", identifiers=(identifier, identifier))


def test_entity_checks_identifier_uniqueness_within_the_issuing_scope():
    fields = {"namespace": "sample-code", "value": "project-42"}
    legacy = Identifier.model_validate(fields)
    first = Identifier(issuer="example-a", **fields)
    other = Identifier(issuer="example-b", **fields)
    entity = Entity(entity_id=uuid4(), entity_type="project", identifiers=(legacy, first, other))

    assert legacy.issuer is None
    assert legacy.model_dump() == fields
    assert Identifier.model_validate_json(json.dumps(fields)) == legacy
    assert Entity.model_validate_json(entity.model_dump_json()) == entity
    with pytest.raises(ValidationError, match="identifiers must be unique by issuer"):
        Entity(entity_id=uuid4(), entity_type="project", identifiers=(first, first))


def test_models_revalidate_nested_instances_and_freeze_collections():
    entity = Entity(entity_id=uuid4(), entity_type="project")
    assert entity.mention_ids == ()
    assert entity.identifiers == ()
    with pytest.raises(ValidationError, match="frozen"):
        entity.entity_type = "another-type"
    with pytest.raises(ValidationError, match="valid tuple"):
        Entity.model_validate({"entity_id": uuid4(), "entity_type": "project", "mention_ids": []})

    invalid_span = SourceSpan.model_construct(input_id=uuid4(), start=1, end=1)
    with pytest.raises(ValidationError, match="start must be before end"):
        EntityMention(mention_id=uuid4(), entity_type="project", source_span=invalid_span)


def test_statement_object_requires_discriminator_for_python_and_json_objects():
    entity = EntityReference(entity_id=uuid4())
    statement = Statement(
        statement_id=uuid4(),
        subject=entity,
        predicate="description",
        object=LiteralValue(datatype=LiteralDatatype.STRING, value="description value"),
        polarity=StatementPolarity.NEGATIVE,
        certainty=StatementCertainty.UNCERTAIN,
        is_hypothetical=True,
        origin=StatementOrigin.EXTRACTED,
        source_spans=(SourceSpan(input_id=uuid4(), start=0, end=1),),
    )
    assert Statement.model_validate_json(statement.model_dump_json()) == statement
    assert Statement.model_validate(statement.model_dump()) == statement
    python_data = statement.model_dump()
    del python_data["subject"]["kind"]
    assert Statement.model_validate(python_data).subject == entity
    del python_data["object"]["kind"]
    with pytest.raises(ValidationError, match="Unable to extract tag"):
        Statement.model_validate(python_data)
    no_object_tag_json = statement.model_dump_json().replace('"kind":"literal",', "")
    with pytest.raises(ValidationError, match="Unable to extract tag"):
        Statement.model_validate_json(no_object_tag_json)
    wrong_object_tag_json = statement.model_dump_json().replace(
        '"kind":"literal"', '"kind":"other"'
    )
    with pytest.raises(ValidationError, match="does not match any of the expected tags"):
        Statement.model_validate_json(wrong_object_tag_json)


def test_synthetic_secret_values_are_hidden_from_repr_and_custom_error_message():
    canary = "SYNTHETIC_SECRET_CANARY"
    source = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(), direction=InputDirection.INPUT, principal_id=canary
        ),
        text=canary,
    )
    span = SourceSpan(input_id=source.input_id, start=0, end=len(source.text))
    identifier = Identifier(namespace=canary, value=canary)
    mention = EntityMention(mention_id=uuid4(), entity_type=canary, source_span=span)
    entity = Entity(
        entity_id=uuid4(),
        entity_type=canary,
        mention_ids=(mention.mention_id,),
        identifiers=(identifier,),
    )
    statement = Statement(
        statement_id=uuid4(),
        subject=EntityReference(entity_id=entity.entity_id),
        predicate=canary,
        object=LiteralValue(datatype=LiteralDatatype.STRING, value=canary),
        polarity=StatementPolarity.POSITIVE,
        certainty=StatementCertainty.CERTAIN,
        is_hypothetical=False,
        origin=StatementOrigin.EXTRACTED,
        source_spans=(span,),
    )
    for item in (source, source.context, identifier, mention, entity, statement, statement.object):
        assert canary not in repr(item)

    with pytest.raises(ValidationError, match="literal value must match") as error:
        LiteralValue(datatype=LiteralDatatype.INTEGER, value=canary)
    assert canary not in str(error.value)
