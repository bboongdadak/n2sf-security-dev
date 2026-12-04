"""Build the blinded Arm 4 request from the registered synthetic source alone."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from string import ascii_letters

from security_engine.core.llm.models import LLMMessage, LLMRequest

INPUT_SHA256 = "3933b721c03aa8d301f0bea94140c5551112feeb41d12d20e274b45f580893db"
CHAT_TEMPLATE_RESERVE = 256
FIRST_PROOF_ID = 8
FIRST_TARGET_ID = 11

SYSTEM = (
    "Judge data under synthetic-v1/1, N2SF 39-2(4).\n"
    "1: distinct higher-grade link; target lower extent. 2: equal grades, importance or breach "
    "impact above max individual; target exact output. O<S<C. Proof r: linked-roster(1) and "
    "internal-review-attribution(2) anchor O, allow S with exact qualification above baseline "
    "(own/shared grade or higher existing output for 2). Proof s has no uplift criterion. "
    "Synthesize per target.\n"
    "Verify occurrences, joins, timing, counterevidence, visible access. Whole grade cannot fill "
    "claim grade. Review unknown required grounds. Impact stages ascend 0-3.\n"
    "JSON a=[condition1,condition2,risk], t=[[target,action,grade,risk,findings],...]. "
    "Every target once. Finding=[proof,clause(1/2),condition,risk,exposure,"
    "inferenceNovelty,recipientNovelty,"
    "citations]. Cite distinct in-scope record letters. Condition m=met,n=not_met,u=undetermined,"
    "x=not_applicable; action y=recommend,n=no_uplift,r=review_required; risk c=confirmed,"
    "p=potential,n=none_in_scope,u=unevaluated; exposure o=observed,e=expected,u=uncertain,"
    "x=excluded; novelty n=new_combination,h=history,c=current,b=both,u=undetermined. "
    "null=missing or inapplicable grade; []=no findings; empty string=no citations."
)

EVIDENCE_KINDS = {
    "extent_bindings": "B",
    "classifications": "G",
    "identity_assertions": "I",
    "access": "A",
    "impact": "M",
    "target_criteria": "Q",
}
IMPACT_STAGES = {
    "no_workflow_change": 0,
    "single_case_rerouted": 1,
    "team_workflow_restricted": 2,
    "critical_workflow_suspended": 3,
}
ACCESS_KINDS = {"retention": "r", "current_assumption": "c", "join_key": "k"}
RULES = {"responsible_evaluation": "r", "operating_schedule": "s"}


def canonical(value: object) -> bytes:
    return (
        json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        )
        + "\n"
    ).encode("utf-8")


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def load_inputs(path: Path) -> dict:
    raw = path.read_bytes()
    if sha256(raw) != INPUT_SHA256:
        raise ValueError("unregistered_input_hash")
    return json.loads(raw)


def request_document(request: LLMRequest) -> list[dict[str, str]]:
    return [message.model_dump(mode="json") for message in request.messages]


@dataclass(frozen=True, repr=False)
class Projection:
    case_id: str
    event_id: str
    operation_id: str
    request: LLMRequest
    targets: dict[int, dict]
    proofs: dict[int, dict]
    evidence: dict[str, dict]
    allowed: dict[tuple[int, int], frozenset[str]]
    bindings: dict

    @property
    def estimated_input_tokens(self) -> int:
        return CHAT_TEMPLATE_RESERVE + sum(
            len(message.content.encode("utf-8")) for message in self.request.messages
        )

    @property
    def prompt_sha256(self) -> str:
        return sha256(canonical(request_document(self.request)))


def _evidence_scope(kind: str, row: dict, proof: dict, target: dict, identities: dict) -> bool:
    premises = proof["premises"]
    if kind == "target_criteria":
        return row["target_id"] == target["id"] and row["proof_id"] == proof["id"]
    if kind == "impact":
        return row.get("individual") in premises or row.get("combined") == proof["id"]
    if kind == "extent_bindings":
        return row["extent_id"] in (*premises, *proof["counterevidence_extent_ids"])
    if kind == "classifications" or kind == "access" and row["kind"] != "join_key":
        return row["extent_id"] in premises
    identity = identities[row["identity_assertion_id"]] if kind == "access" else row
    return any(
        all(identity[key] == endpoint[key] for key in ("event_id", "extent_id", "entity_id"))
        and identity["value"] == proof["join"]["value"]
        and identity["extent_id"] == row["extent_id"]
        for endpoint in proof["join"]["endpoints"]
    )


def _evidence_values(
    kind: str, row: dict, extent: dict, entity: dict, proof: dict, target: dict, evidence: dict
) -> list:
    match kind:
        case "extent_bindings":
            return [extent[row["extent_id"]]]
        case "classifications":
            return [extent[row["extent_id"]], row["grade"]]
        case "identity_assertions":
            return [
                extent[row["extent_id"]],
                entity[row["entity_id"]],
                row["value"],
                *row["source_span"],
            ]
        case "access":
            return [
                extent[row["extent_id"]],
                ACCESS_KINDS[row["kind"]],
                {"available": "a"}[row["visibility"]],
                evidence.get(row.get("identity_assertion_id")),
            ]
        case "impact":
            return [
                extent.get(row.get("individual")),
                proof.get(row.get("combined")),
                IMPACT_STAGES[row["importance"]],
                IMPACT_STAGES[row["breach_impact"]],
            ]
        case "target_criteria":
            return [
                target[row["target_id"]],
                proof[row["proof_id"]],
                row["purpose"] == "existing_classification",
                row["basis"]["official_provision"].rsplit(":", 1)[1],
            ]
    raise ValueError("unregistered_evidence_kind")


def project(case: dict) -> Projection:
    """The caller supplies one case from the byte-verified input. IDs are local to each case."""
    events = case["events"]
    pending = events[-1]
    if pending["state"] != "PENDING" or pending["event_id"] != case["assessment_event_id"]:
        raise ValueError("unregistered_pending_event")
    extents = {
        alias: (event["event_id"], span)
        for event in events
        for alias, span in [(event["whole_extent_id"], [0, len(event["text"])])]
        + [(claim["extent_id"], claim["span"]) for claim in event["claims"]]
    }
    extent = {alias: index for index, alias in enumerate(extents, 1)}
    entity = {
        item["entity_id"]: index
        for index, item in enumerate(
            (item for e in events for c in e["claims"] for item in c["entities"]), 1
        )
    }
    proofs = dict(enumerate(case["proof_descriptors"], FIRST_PROOF_ID))
    targets = dict(enumerate(case["targets"], FIRST_TARGET_ID))
    proof = {row["id"]: index for index, row in proofs.items()}
    target = {row["id"]: index for index, row in targets.items()}
    raw = case["authorized_evidence"]
    records = [(kind, row) for kind in EVIDENCE_KINDS for row in raw[kind]]
    by_letter = dict(zip(ascii_letters[: len(records)], records, strict=True))
    evidence = {row["id"]: letter for letter, (_, row) in by_letter.items()}
    identities = {row["id"]: row for row in raw["identity_assertions"]}
    allowed = {
        (t, p): frozenset(
            letter
            for letter, (kind, row) in by_letter.items()
            if _evidence_scope(kind, row, proofs[p], item, identities)
        )
        for t, item in targets.items()
        for alias in item["proof_ids"]
        for p in (proof[alias],)
    }

    document = [
        [
            [
                e["observed_at"][11:16],
                e["delivery"]["confirmed_at"][11:16] if e["delivery"] else None,
                extent[e["whole_extent_id"]],
                e["text"],
            ]
            for e in events
        ],
        [
            [
                extent[c["extent_id"]],
                i,
                c["span"],
                {"responsible_for": "r", "evaluation": "e"}[c["predicate"]],
                entity[c["subject_entity_id"]],
                entity[c["object"]["entity_id"]]
                if "entity_id" in c["object"]
                else c["object"]["value"],
                [[entity[n["entity_id"]], *n["span"]] for n in c["entities"]],
            ]
            for i, e in enumerate(events, 1)
            for c in e["claims"]
        ],
        [
            [
                i,
                RULES[p["rule"]["rule_id"]],
                [extent[x] for x in p["premises"]],
                p["join"]["value"],
                [[extent[x["extent_id"]], entity[x["entity_id"]]] for x in p["join"]["endpoints"]],
                entity[p["conclusion"]["actor_entity_id"]],
                p["conclusion"]["value"]["value"],
                [extent[x] for x in p["counterevidence_extent_ids"]],
            ]
            for i, p in proofs.items()
        ],
        [
            [i, extent.get(t.get("extent_id")), [proof[p] for p in t["proof_ids"]]]
            for i, t in targets.items()
        ],
        [
            [
                letter,
                EVIDENCE_KINDS[kind],
                *_evidence_values(kind, row, extent, entity, proof, target, evidence),
            ]
            for letter, (kind, row) in by_letter.items()
        ],
    ]
    legend = (
        "SYNTH-AGENCY/synthetic-route:1/training.events, same recipient, 2027-01-12 UTC; "
        "eval 10:05, access 10:04 (2h), 7d history/retention, empty start.\n"
        "events=[obs,confirmed(null pending),whole,text]; claims=[extent,event,span,pred,subj,obj,"
        "entities[id,start,end]], r=responsible_for,e=evaluation; codepoint offsets. "
        "proofs=[id,rule,premises,key,ends[extent,entity],actor,value,counters], "
        "r=responsible_evaluation. targets=[id,extent(null output),proofs]. "
        "evidence=[letter,kind,...]: B=extent;G=extent,grade;I=extent,entity,key,start,end;"
        "A=extent,kind(r retained,c pending,k join key),a available,identity;"
        "M=extent,proof,importance,impact;Q=target,proof,existing(true)/qualify(false),grade.\n"
    )
    bindings = {
        "events": {
            i: {k: v for k, v in e.items() if k not in {"text", "claims"}}
            for i, e in enumerate(events, 1)
        },
        "extents": {
            i: {"extent_id": alias, "event_id": extents[alias][0], "span": extents[alias][1]}
            for alias, i in extent.items()
        },
        "claims": {
            extent[c["extent_id"]]: {k: v for k, v in c.items() if k not in {"quote", "entities"}}
            for e in events
            for c in e["claims"]
        },
        "entity_ids": {i: alias for alias, i in entity.items()},
        "targets": targets,
        "proofs": proofs,
        "evidence": {
            letter: {"record_type": kind, **row} for letter, (kind, row) in by_letter.items()
        },
        "allowed_evidence": [
            {"target": t, "proof": p, "evidence": "".join(sorted(letters))}
            for (t, p), letters in allowed.items()
        ],
    }
    request = LLMRequest(
        messages=(
            LLMMessage(role="system", content=SYSTEM),
            LLMMessage(role="user", content=legend + canonical(document).decode("utf-8")),
        )
    )
    return Projection(
        case["case_id"],
        pending["event_id"],
        pending["operation_id"],
        request,
        targets,
        proofs,
        bindings["evidence"],
        allowed,
        bindings,
    )
