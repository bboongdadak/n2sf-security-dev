"""Trusted providers and the sole receiver for an isolated synthetic scope."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from secrets import token_hex
from threading import Lock
from time import monotonic
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect
from starlette.types import Message, Receive, Scope, Send

from policy.decisions import POLICY_ID, SYNTHETIC_ORIGINAL_MASK_POLICY_ID
from schemas.decisions import (
    AggregationResult,
    BoundAnalysis,
    Classification,
    CombinationRisk,
    DecisionRequest,
    RequestContext,
)
from security_engine.api.admin_models import AnalysisIngest, TransmissionIngest
from security_engine.api.difc_audit import (
    AnalysisObservation,
    admin_decision_id,
    create_audited_difc_app,
)
from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
    ScopeKey,
)
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationReason,
    ClassificationResult,
    EvidenceKind,
    classify,
)
from security_engine.storage.admin import AdminStore, admin_request_id, text_digest
from transformation.masking import mask_prompt

from .config import DESTINATION_ID, SEND_GRANT, ClosedPolicy, Registration
from .ledger import DeliveryLedger, PriorDelivery
from .graph_review import review_graph
from .protocol import (
    DESTINATION,
    HOST,
    MAX_CHAT_BYTES,
    MAX_DECISION_BYTES,
    RECEIVER_HOST,
    REQUEST_HEADER,
    SERVICE_HEADER,
    TICKET_HEADER,
    TOKEN,
    Chat,
    exact_json_headers,
    matches_secret,
    unique_json,
    wire_digest,
)

AnalyzeInput = Callable[[InputData], Awaitable[AnalysisResult]]
LEASE_SECONDS = 240


@dataclass
class _Run:
    request: DecisionRequest
    scope: ScopeKey
    deadline: float
    observed_at: datetime
    attempt_id: UUID = field(default_factory=uuid4)
    body_hash: str | None = None
    source_id: str | None = None
    analysis_id: UUID | None = None
    replacement: str | None = field(default=None, repr=False)
    ticket: str | None = field(default=None, repr=False)

    @property
    def final_prompt(self) -> str:
        return self.replacement if self.replacement is not None else self.request.prompt

    @property
    def request_id(self) -> UUID:
        return admin_request_id(self.request.request_id)

    @property
    def decision_id(self) -> UUID:
        return admin_decision_id(self.request.request_id)


@dataclass
class _Scope:
    registration: Registration
    key: ScopeKey
    service_secret: str = field(repr=False)
    active: _Run | None = None
    poisoned: bool = False
    lock: Lock = field(default_factory=Lock, repr=False)

    @property
    def scope(self) -> ScopeKey:
        return self.key


def _public_source(result: ClassificationResult) -> str | None:
    if (
        result.analysis_status == AnalysisStatus.SUCCESS
        and result.recommended_grade == "O"
        and not result.review_required
        and result.reason_codes == (ClassificationReason.EXPLICIT_PUBLIC_APPROVAL,)
        and len(result.evidence) == 1
        and result.evidence[0].kind == EvidenceKind.PUBLIC_APPROVAL
    ):
        return result.evidence[0].rule_id
    return None


def _local_post(request: Request, host: str, path: bytes) -> bool:
    return (
        request.client is not None
        and request.client.host == HOST
        and request.scope["scheme"] == "http"
        and request.scope.get("raw_path") == path
        and not request.scope["query_string"]
        and request.headers.getlist("host") == [host]
        and request.method == "POST"
    )


class SyntheticDelivery:
    def __init__(
        self,
        store: AdminStore,
        policy: ClosedPolicy,
        classification: ClassificationPolicy,
        service_secrets: dict[str, str],
        analyze_input: AnalyzeInput,
        *,
        decision_port: int,
        semantic_client_factory=None,
    ) -> None:
        if not policy.binds(classification) or store.classification_policy != classification:
            raise ValueError("classification_and_closed_policy_mismatch")
        if service_secrets.keys() != {item.name for item in policy.registrations}:
            raise ValueError("synthetic_registration_secret_mismatch")
        if not all(TOKEN.fullmatch(secret) for secret in service_secrets.values()) or len(
            set(service_secrets.values())
        ) != len(service_secrets):
            raise ValueError("invalid_synthetic_service_secrets")
        self.store = store
        self.policy = policy
        self.classification = classification
        self.analyze_input = analyze_input
        self.semantic_client_factory = semantic_client_factory
        self.ledger = DeliveryLedger(store)
        self.current: ContextVar[tuple[_Scope, _Run]] = ContextVar("synthetic_delivery_run")
        self.scopes = {}
        for registration in policy.registrations:
            scope = registration.new_scope(policy.organization_id)
            state = _Scope(registration, scope, service_secrets[registration.name])
            self.ledger.open(
                scope, policy, classification.model_dump(mode="json"), datetime.now(UTC)
            )
            self.scopes[registration.name] = state
        self.decision_host = f"{HOST}:{decision_port}"
        self.audited = create_audited_difc_app(
            store,
            resolve_context=self.resolve_context,
            analyze=self.analyze,
            allow_original_mask=bool(policy.original_masks),
        )
        self.receiver = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
        self.receiver.add_api_route("/chat", self.receive, methods=["POST"])

    def resolve_context(self, request: DecisionRequest) -> RequestContext | None:
        state, run = self.current.get()
        registration = state.registration
        if (
            request != run.request
            or request.destination != registration.destination
            or request.conversation_id != registration.conversation_id
        ):
            return None
        return RequestContext(
            request_id=request.request_id,
            principal_id=run.scope.principal_id,
            session_id=run.scope.session_id,
            conversation_id=registration.conversation_id,
            permissions=registration.grants,
        )

    def _history(self, scope: ScopeKey, conversation: str) -> list[PriorDelivery]:
        # Completeness comes from exclusive receiver admission under this fresh scope's
        # reservation and the durable journal. AdminStore's projection remains partial.
        accepted = self.ledger.accepted(scope)
        exposure = self.store.exposure_state(scope)
        confirmed = {item["event_id"]: item for item in exposure["confirmed"]}
        if (
            exposure["uncertain"]
            or exposure["issues"] != ["history_unverified"]
            or len(confirmed) != len(exposure["confirmed"])
            or confirmed.keys() != accepted.keys()
        ):
            raise ValueError("synthetic_history_mismatch")

        history = []
        for event_id, item in confirmed.items():
            row = accepted[event_id]
            saved_event = TransmissionIngest.model_validate_json(json.dumps(row["transmission"]))
            projected = TransmissionIngest.model_validate_json(
                json.dumps({key: value for key, value in item.items() if key != "analysis"})
            )
            result = AnalysisResult.model_validate_json(json.dumps(item["analysis"]))
            snapshot = AnalysisIngest(scope=scope, variant="original", result=result)
            source = _public_source(classify(snapshot.result, self.classification))
            expected_body = Chat(prompt=result.input.text, conversation_id=conversation).wire()
            if (
                saved_event != projected
                or not projected.verified_delivery
                or projected.upstream_status != 200
                or projected.actual_recipient_scope_id != scope.recipient_scope_id
                or projected.request_id != result.input.context.request_id
                or projected.decision_id != admin_decision_id(str(projected.request_id))
                or projected.payload_analysis_id != result.metadata.analysis_id
                or projected.payload_text_hash != text_digest(result.input.text)
                or result.input.context.destination_id != DESTINATION_ID
                or row["request_id"] != str(projected.request_id)
                or row["wire_hash"] != wire_digest(expected_body)
                or row["body"] != expected_body
                or source not in self.policy.public_source_ids
                or source != row["source_id"]
            ):
                raise ValueError("synthetic_history_receipt_mismatch")
            history.append(PriorDelivery(event_id, source, str(result.metadata.analysis_id), result, projected.observed_at))
        return history

    def _approved_replacement(
        self, state: _Scope, result: AnalysisResult, classified: ClassificationResult
    ) -> tuple[str, str] | None:
        prompt = result.input.text
        candidates = (
            rule
            for rule in self.policy.original_masks
            if rule.registration == state.registration.name
            and rule.original_sha256 == text_digest(prompt)
        )
        rule = next(candidates, None)
        if rule is None or result.status is not AnalysisStatus.SUCCESS:
            return None
        if not classified.evidence or any(
            evidence.rule_id != rule.sensitive_rule
            or evidence.grade != "S"
            or not any(
                rule.target in prompt[span.start : span.end] for span in evidence.source_spans
            )
            for evidence in classified.evidence
        ):
            return None
        approved = next(
            approved
            for approved in self.classification.public_approvals
            if approved.rule_id == rule.replacement_source
        )
        replacement = mask_prompt(prompt, (rule.target,))
        if replacement is None or replacement != approved.text or rule.target in replacement:
            return None
        return rule.target, replacement

    def analyze(self, request: DecisionRequest, version: int, prompt: str) -> AnalysisObservation:
        state, run = self.current.get()
        context = self.resolve_context(request)
        if (
            version not in (1, 2)
            or prompt != (request.prompt if version == 1 else run.replacement)
            or context is None
            or SEND_GRANT not in state.registration.grants
        ):
            return None
        source = InputData(
            input_id=uuid4(),
            text=prompt,
            context=InputContext(
                request_id=run.request_id,
                direction=InputDirection.INPUT,
                organization_id=run.scope.organization_id,
                principal_id=context.principal_id,
                session_id=context.session_id,
                destination_id=DESTINATION_ID,
                received_at=run.observed_at,
            ),
        )
        result = asyncio.run(self.analyze_input(source))
        if result.input != source:
            return None
        variant = "original" if version == 1 else "masked"
        snapshot = AnalysisIngest(scope=run.scope, variant=variant, result=result)
        classified = classify(result, self.classification)
        grade = classified.recommended_grade
        effective = None
        risk = None
        targets = ()
        if grade == "S" and version == 1:
            approved = self._approved_replacement(state, result, classified)
            if approved is not None:
                target, run.replacement = approved
                targets = (target,)
        if grade not in ("C", "S"):
            source_id = _public_source(classified)
            if source_id not in self.policy.public_source_ids:
                # Independently approved source text may be kept for operator review
                # if analysis is incomplete. Unapproved text remains in memory only.
                return (
                    snapshot
                    if any(rule.text == prompt for rule in self.classification.public_approvals)
                    else None
                )
            try:
                history = self._history(run.scope, state.registration.conversation_id)
                matches = [
                    entry
                    for entry in history
                    if any(
                        {source_id, entry.source_id} == set(pair)
                        for pair in self.policy.denied_pairs
                    )
                ]
                graph = None
                if self.policy.graph is not None:
                    graph = review_graph(self.policy.graph, run.scope, source_id, result, history, run.observed_at,
                        semantic_client_factory=self.semantic_client_factory,
                        semantic_seconds=max(0.1, min(90.0, run.deadline - monotonic() - 20.0)))
                    self.ledger.record_graph(run.scope, run.request_id, graph.summary())
                    matches = list({item.event_id: item for item in (*matches, *graph.matches)}.values())
                self.ledger.record_check(run.scope, run.request_id, source_id, matches)
            except Exception:
                self._poison(state)
                return snapshot
            detected = bool(matches) or (graph is not None and graph.status == "block")
            if detected or graph is None or graph.status == "clear":
                effective = "C" if detected else "O"
                risk = CombinationRisk(
                    detected=detected,
                    related_analysis_ids=[entry.analysis_id for entry in matches],
                )
                if not detected:
                    run.source_id = source_id
                    run.analysis_id = result.metadata.analysis_id
            # An unresolved graph has no effective grade or combination clearance.
            # DIFC therefore holds the exact body, retaining its audit snapshot.
        bound = BoundAnalysis(
            body_version=version,
            prompt=prompt,
            confirmed_original_grade=grade,
            mask_targets=targets,
            result=AggregationResult(
                schema_version="0.1",
                request_id=request.request_id,
                analysis_id=str(result.metadata.analysis_id),
                principal_id=context.principal_id,
                session_id=context.session_id,
                direction="input",
                destination_id=DESTINATION_ID,
                analysis_status=result.status.value,
                classification=Classification(original_grade=grade, effective_grade=effective),
                combination_risk=risk,
            ),
        )
        if grade in ("C", "S") and not targets:
            return bound if version == 1 else None
        return bound, snapshot

    @staticmethod
    def _poison(state: _Scope) -> None:
        with state.lock:
            state.poisoned = True
            if state.active is not None:
                state.active.ticket = None

    def _begin(self, state: _Scope, request: DecisionRequest) -> _Run | None:
        with state.lock:
            if state.active is not None and state.active.deadline <= monotonic():
                state.poisoned = True
                state.active.ticket = None
            if state.poisoned or state.active is not None:
                return None
            run = _Run(request, state.key, monotonic() + LEASE_SECONDS, datetime.now(UTC))
            state.active = run
            return run

    def _finish(self, state: _Scope, run: _Run) -> str | None:
        detail = self.store.detail(run.request_id)
        (decision,) = detail["decisions"]
        expected_policy = (
            SYNTHETIC_ORIGINAL_MASK_POLICY_ID if run.replacement is not None else POLICY_ID
        )
        if (
            decision["decision_id"] != str(run.decision_id)
            or decision["policy_version"] != expected_policy
            or detail["request"]["request_id"] != str(run.request_id)
            or detail["transmission_events"]
        ):
            raise ValueError("synthetic_decision_receipt_mismatch")
        if decision["action"] in ("BLOCK", "HOLD"):
            self.store.ingest_transmission(
                TransmissionIngest(
                    event_id=uuid4(),
                    attempt_id=run.attempt_id,
                    request_id=run.request_id,
                    decision_id=run.decision_id,
                    outcome="NOT_FORWARDED",
                    observed_at=datetime.now(UTC),
                )
            )
            with state.lock:
                state.active = None
            return None
        masked = run.replacement is not None
        variant = "masked" if masked else "original"
        expected_action = "MASK" if masked else "ALLOW"
        expected_reason = "replacement_approved" if masked else "open_grade_allowed"
        expected_grade = "S" if masked else "O"
        binding_key = "replacement_analysis_id" if masked else "original_analysis_id"
        if (
            decision["action"] != expected_action
            or decision["reason_code"] != expected_reason
            or decision["original_grade"] != expected_grade
            or run.source_id is None
            or run.analysis_id is None
            or decision["analysis_id"] != str(run.analysis_id)
            or decision["difc"][binding_key] != str(run.analysis_id)
            or any(detail["request"][key] != value for key, value in run.scope.model_dump().items())
            or detail["request"]["destination_id"] != DESTINATION_ID
        ):
            raise ValueError("synthetic_release_without_bound_evidence")
        final = decision["difc"]["body_versions"][-1]
        if (final["original_grade"], final["effective_grade"]) != ("O", "O"):
            raise ValueError("synthetic_release_final_grade_mismatch")
        (analysis,) = (item for item in detail["analyses"] if item["variant"] == variant)
        if (
            analysis["analysis_id"] != str(run.analysis_id)
            or analysis["text_hash"] != text_digest(run.final_prompt)
            or analysis["result"]["status"] != "success"
            or analysis["result"]["input"]["text"] != run.final_prompt
        ):
            raise ValueError("synthetic_release_snapshot_mismatch")
        body = Chat(
            prompt=run.final_prompt, conversation_id=state.registration.conversation_id
        ).wire()
        with state.lock:
            if state.poisoned or state.active is not run or run.deadline <= monotonic():
                raise ValueError("synthetic_reservation_unavailable")
            run.body_hash = wire_digest(body)
            run.ticket = token_hex(32)
            return run.ticket

    async def decision(self, asgi: Scope, receive: Receive, send: Send) -> None:
        if asgi["type"] == "lifespan":
            await self.audited(asgi, receive, send)
            return
        if asgi["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
            return
        request = Request(asgi, receive)
        if not _local_post(request, self.decision_host, b"/decisions"):
            await JSONResponse({"detail": "synthetic_route_denied"}, 403)(asgi, receive, send)
            return
        supplied = request.headers.getlist(SERVICE_HEADER)
        states = [
            state
            for state in self.scopes.values()
            if matches_secret(supplied, state.service_secret)
        ]
        if len(states) != 1:
            await JSONResponse({"detail": "synthetic_proxy_required"}, 401)(asgi, receive, send)
            return
        if not exact_json_headers(request.headers.getlist, MAX_DECISION_BYTES):
            await JSONResponse({"detail": "invalid_synthetic_request"}, 400)(asgi, receive, send)
            return
        try:
            body = await request.body()
            decision_request = DecisionRequest.model_validate(unique_json(body))
        except (ValueError, RecursionError, ClientDisconnect):
            await JSONResponse({"detail": "invalid_synthetic_request"}, 400)(asgi, receive, send)
            return
        state = states[0]
        run = self._begin(state, decision_request)
        if run is None:
            await JSONResponse({"detail": "synthetic_scope_unavailable"}, 409)(asgi, receive, send)
            return
        replay = True
        started = False

        async def replay_body() -> Message:
            nonlocal replay
            if replay:
                replay = False
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        async def attest(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                if message["status"] == 200:
                    ticket = await run_in_threadpool(self._finish, state, run)
                    headers = MutableHeaders(scope=message)
                    headers["Cache-Control"] = "no-store"
                    if ticket is not None:
                        headers[TICKET_HEADER] = ticket
                else:
                    self._poison(state)
                started = True
            await send(message)

        token = self.current.set((state, run))
        try:
            await self.audited(asgi, replay_body, attest)
        except Exception:
            self._poison(state)
            if started:
                raise
            await JSONResponse({"detail": "synthetic_decision_unavailable"}, 503)(
                asgi, receive, send
            )
        except BaseException:
            self._poison(state)
            raise
        finally:
            self.current.reset(token)

    def _accept(self, tickets: list[str], requests: list[str], body: bytes) -> Response:
        for state in self.scopes.values():
            with state.lock:
                run = state.active
                if run is None or run.ticket is None or not matches_secret(tickets, run.ticket):
                    continue
                run.ticket = None
                if (
                    state.poisoned
                    or run.deadline <= monotonic()
                    or requests != [run.request.request_id]
                    or run.request.destination != DESTINATION
                    or run.request.conversation_id != state.registration.conversation_id
                    or run.body_hash != wire_digest(body)
                    or run.source_id is None
                    or run.analysis_id is None
                ):
                    state.poisoned = True
                    break
            event = TransmissionIngest(
                event_id=uuid4(),
                attempt_id=run.attempt_id,
                request_id=run.request_id,
                decision_id=run.decision_id,
                payload_analysis_id=run.analysis_id,
                payload_text_hash=text_digest(run.final_prompt),
                actual_recipient_scope_id=run.scope.recipient_scope_id,
                outcome="UPSTREAM_RESPONDED",
                upstream_status=200,
                verified_delivery=True,
                observed_at=datetime.now(UTC),
            )
            try:
                self.ledger.record_receipt(run.scope, run.source_id, body, event)
            except Exception:
                self._poison(state)
                return JSONResponse({"detail": "synthetic_receipt_unavailable"}, status_code=503)
            with state.lock:
                state.active = None
            return JSONResponse(
                {
                    "request_id": str(run.request_id),
                    "decision_id": str(run.decision_id),
                    "attempt_id": str(run.attempt_id),
                    "receipt_id": str(event.event_id),
                    "wire_hash": run.body_hash,
                },
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse({"detail": "synthetic_ticket_required"}, status_code=403)

    async def receive(self, request: Request) -> Response:
        if not _local_post(request, RECEIVER_HOST, b"/chat"):
            return JSONResponse({"detail": "synthetic_route_denied"}, status_code=403)
        tickets = request.headers.getlist(TICKET_HEADER)
        receiver_headers = {
            "host",
            "content-length",
            "content-type",
            TICKET_HEADER.lower(),
            REQUEST_HEADER.lower(),
        }
        if set(request.headers.keys()) != receiver_headers or not exact_json_headers(
            request.headers.getlist, MAX_CHAT_BYTES
        ):
            return JSONResponse({"detail": "synthetic_ticket_required"}, status_code=403)
        body = await request.body()
        return await run_in_threadpool(
            self._accept, tickets, request.headers.getlist(REQUEST_HEADER), body
        )
