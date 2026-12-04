"""Map registered Phase 6.9 inputs to the engine's synthetic transport boundary."""

from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from security_engine.core.models import InputContext, InputData, InputDirection, ScopeKey

from .phase69_natural_corpus import PilotSession
from .phase69_natural_driver import NaturalTurn, ObservedTransport, TransportOutcome

_EPOCH = datetime(2032, 2, 2, tzinfo=UTC)
_OUTCOMES = {
    "confirmed": TransportOutcome.SENT_CONFIRMED,
    "held": TransportOutcome.HELD,
    "failed_before_send": TransportOutcome.FAILED_BEFORE_SEND,
    "receipt_missing": TransportOutcome.RECEIPT_MISSING,
}


def build_natural_turns(
    session: PilotSession, *, replay_same_source: bool = False
) -> tuple[NaturalTurn, ...]:
    """Materialize fresh natural inputs, with a separate exact-source oracle replay mode."""
    label = f"n2sf/phase69/{session.repeat}/{session.model}/{session.case.case_id}"
    run = uuid5(NAMESPACE_URL, label + ("/oracle" if replay_same_source else "/natural"))
    case_started_at = _EPOCH + timedelta(minutes=session.case_number)
    original_sources: dict[tuple[ScopeKey, str], InputData] = {}
    result = []
    for ordinal, turn in enumerate(session.case.turns, start=1):
        attempt = uuid5(run, turn.turn_id)
        started_at = case_started_at + timedelta(seconds=ordinal * 10)
        scope = ScopeKey(
            **session.case.scope.model_dump(), recipient_scope_id=turn.recipient_scope_id
        )
        key = scope, turn.text
        source = original_sources.get(key)
        if source is None:
            source = InputData(
                input_id=uuid5(attempt, "input"),
                context=InputContext(
                    request_id=uuid5(attempt, "request"),
                    direction=InputDirection.INPUT,
                    **session.case.scope.model_dump(),
                    destination_id=turn.recipient_scope_id,
                    received_at=started_at,
                ),
                text=turn.text,
            )
            if replay_same_source:
                original_sources[key] = source
        observed = None
        if turn.transport_event is not None:
            outcome = _OUTCOMES[turn.transport_event]
            observed = ObservedTransport(
                outcome=outcome,
                event_id=uuid5(attempt, "observed-outcome"),
                observed_at=started_at + timedelta(seconds=1),
                actual_scope=scope if outcome is TransportOutcome.SENT_CONFIRMED else None,
            )
        result.append(
            NaturalTurn(
                input=source,
                scope=scope,
                operation_id=uuid5(attempt, "operation"),
                stage_event_id=uuid5(attempt, "stage"),
                staged_at=started_at,
                observed=observed,
            )
        )
    return tuple(result)
