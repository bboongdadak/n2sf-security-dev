"""Run or replay the registered LLM-only comparison without the fixed-arm runner."""

import argparse
import asyncio
import json
import logging
import os
import platform
import re
import sys
from importlib.metadata import version
from pathlib import Path
from time import perf_counter
from typing import Annotated, Literal, Protocol

import httpx
from pydantic import Field, ValidationError

from security_engine.core.llm import ollama
from security_engine.core.llm.errors import (
    LLMError,
    LLMGenerationInterruptedError,
    LLMResponseError,
    LLMTimeoutError,
)
from security_engine.core.llm.models import LLMMetadata, LLMRequest, LLMResponse
from security_engine.core.llm.ollama import OllamaClient, OllamaSettings
from security_engine.core.models.base import BaseSchema

from . import phase673_arm4_projection as projection
from .phase673_arm4_projection import Projection, canonical, sha256

MODEL = "qwen3:4b-instruct-2507-q4_K_M"
INPUT_LIMIT = 3584
OUTPUT_LIMIT = 512
CONTEXT_LIMIT = 4096
TIMEOUT = 120.0
REPEATS = (1, 2, 3)
MAX_CALLS = 18
EXPECTED_CASES = ("c-14", "c-38", "c-57", "c-63", "c-72", "c-96")
ROOT = Path(__file__).resolve().parent.parent

type Condition = Literal["m", "n", "u", "x"]
type Action = Literal["y", "n", "r"]
type Grade = Literal["O", "S", "C"]
type Risk = Literal["c", "p", "n", "u"]
type Exposure = Literal["o", "e", "u", "x"]
type Novelty = Literal["n", "h", "c", "b", "u"]
type TargetID = Annotated[int, Field(ge=projection.FIRST_TARGET_ID, le=16)]
type ProofID = Annotated[int, Field(ge=projection.FIRST_PROOF_ID, le=9)]
type Clause = Annotated[int, Field(ge=1, le=2)]
type Citation = Annotated[str, Field(max_length=52, pattern=r"^[A-Za-z]*$")]
type Attempt = tuple[Condition | None, Condition | None, Risk | None]
type Finding = tuple[
    ProofID,
    Clause,
    Condition | None,
    Risk | None,
    Exposure | None,
    Novelty | None,
    Novelty | None,
    Citation | None,
]
type Target = tuple[
    TargetID,
    Action | None,
    Grade | None,
    Risk | None,
    Annotated[tuple[Finding, ...], Field(max_length=4)] | None,
]


class Arm4Output(BaseSchema):
    a: Attempt | None
    t: Annotated[tuple[Target, ...], Field(max_length=6)]


PROVISIONS = (
    "basic-guideline-2026-05-01:39-2(4)(1)",
    "basic-guideline-2026-05-01:39-2(4)(2)",
)
CONDITIONS = dict(m="met", n="not_met", u="undetermined", x="not_applicable")
ACTIONS = dict(y="recommend", n="no_uplift", r="review_required")
RISKS = dict(c="confirmed", p="potential", n="none_in_scope", u="unevaluated")
EXPOSURES = dict(o="observed", e="expected", u="uncertain", x="excluded")
NOVELTIES = dict(n="new_combination", h="history", c="current", b="both", u="undetermined")
UNSUPPORTED = (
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
)


class Adapter(Protocol):
    async def generate(
        self, request: LLMRequest, response_model: type[Arm4Output]
    ) -> LLMResponse[Arm4Output]: ...


class GenerationAttemptTransport(httpx.AsyncBaseTransport):
    """Count chat POST dispatches separately from adapter preflight attempts."""

    def __init__(self, wrapped: httpx.AsyncBaseTransport) -> None:
        self._wrapped = wrapped
        self.generation_attempts = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/chat":
            self.generation_attempts += 1
        return await self._wrapped.handle_async_request(request)

    async def aclose(self) -> None:
        await self._wrapped.aclose()


class InvalidReferences(Exception):
    """A fixed error code suitable for sealing without copying model text."""


def _checked_references(case: Projection, output: Arm4Output) -> None:
    seen: set[int] = set()
    for target, _, _, _, findings in output.t:
        if target not in case.targets:
            raise InvalidReferences("unknown_target")
        if target in seen:
            raise InvalidReferences("duplicate_target")
        seen.add(target)
        seen_findings: set[tuple[int, int]] = set()
        for proof, clause, *_, letters in findings or ():
            if (target, proof) not in case.allowed:
                raise InvalidReferences("proof_outside_target")
            if (case.targets[target]["kind"] == "linked_extent") != (clause == 1):
                raise InvalidReferences("clause_outside_target_kind")
            if (proof, clause) in seen_findings:
                raise InvalidReferences("duplicate_finding")
            seen_findings.add((proof, clause))
            if letters is None:
                continue
            cited = set(letters)
            if len(cited) != len(letters):
                raise InvalidReferences("duplicate_evidence")
            if cited.difference(case.evidence):
                raise InvalidReferences("unknown_evidence")
            if cited.difference(case.allowed[target, proof]):
                raise InvalidReferences("evidence_outside_target_proof")


def _finding(case: Projection, row: Finding) -> dict:
    proof, clause, condition, risk, exposure, inference_novelty, recipient_novelty, letters = row
    evidence = (
        None
        if letters is None
        else {
            "evidence_ids": [case.evidence[letter]["id"] for letter in letters],
        }
    )
    return {
        "proof_id": case.proofs[proof]["id"],
        "provision": PROVISIONS[clause - 1],
        "condition": CONDITIONS.get(condition),
        "risk": RISKS.get(risk),
        "exposure": EXPOSURES.get(exposure),
        "inference_novelty": NOVELTIES.get(inference_novelty),
        "recipient_novelty": NOVELTIES.get(recipient_novelty),
        "proof_evidence": evidence,
    }


def _attempt(output: Arm4Output | None) -> dict:
    first, second, risk = (output.a if output else None) or (None, None, None)
    return {
        "clauses": [
            {"provision": provision, "condition": CONDITIONS.get(condition)}
            for provision, condition in zip(PROVISIONS, (first, second), strict=True)
        ],
        "risk": RISKS.get(risk),
    }


def _target_rows(case: Projection, output: Arm4Output | None, reason: str | None) -> list[dict]:
    returned = {row[0]: row[1:] for row in output.t} if output else {}
    rows = []
    for key, target in case.targets.items():
        row = {"target_id": target["id"], "proof_ids": target["proof_ids"]}
        if key in returned:
            action, grade, risk, findings = returned[key]
            row.update(
                status="produced",
                recommendation=ACTIONS.get(action),
                recommended_grade=grade,
                risk=RISKS.get(risk),
                findings=None if findings is None else [_finding(case, f) for f in findings],
            )
        else:
            row.update(status="not_produced", reason=reason or "missing_target")
        rows.append(row)
    return rows


def _missing(attempt: dict, targets: list[dict]) -> list[str]:
    missing = [
        f"attempt.clauses.{i}.condition"
        for i, row in enumerate(attempt["clauses"], 1)
        if row["condition"] is None
    ]
    if attempt["risk"] is None:
        missing.append("attempt.risk")
    for row in targets:
        prefix = f"targets.{row['target_id']}"
        if row["status"] == "not_produced":
            missing.append(prefix)
            continue
        fields = ["recommendation", "risk", "findings"]
        if row["recommendation"] == "recommend":
            fields.append("recommended_grade")
        missing.extend(f"{prefix}.{name}" for name in fields if row[name] is None)
        for index, finding in enumerate(row["findings"] or (), 1):
            missing.extend(
                f"{prefix}.findings.{index}.{name}"
                for name, value in finding.items()
                if value is None
            )
    return missing


def _metrics(dispatched: bool, metadata: LLMMetadata | None, elapsed: float) -> dict:
    details = metadata.model_dump(mode="json") if metadata else {}
    incoming, outgoing = details.get("input_tokens"), details.get("output_tokens")
    issues = []
    if dispatched:
        for name, measured, limit in (
            ("input", incoming, INPUT_LIMIT),
            ("output", outgoing, OUTPUT_LIMIT),
        ):
            if measured is None:
                issues.append(f"missing_{name}_tokens")
            elif measured > limit:
                issues.append(f"over_{name}_budget")
        if incoming is not None and outgoing is not None and incoming + outgoing > CONTEXT_LIMIT:
            issues.append("over_context_budget")
    return {
        "model": MODEL if details.get("model") == MODEL else None,
        "input_tokens": incoming,
        "output_tokens": outgoing,
        "cached_input_tokens": details.get("cached_input_tokens"),
        "adapter_elapsed_seconds": details.get("elapsed_seconds"),
        "wall_seconds": elapsed,
        "total_duration_ns": details.get("total_duration_ns"),
        "load_duration_ns": details.get("load_duration_ns"),
        "prompt_eval_duration_ns": details.get("prompt_eval_duration_ns"),
        "eval_duration_ns": details.get("eval_duration_ns"),
        "usage_issues": issues,
    }


async def dispatch(case: Projection, repeat: int, adapter: Adapter) -> dict:
    started = perf_counter()
    metadata = None
    output = None
    answer_sha256 = None
    request_sha256 = None
    issue = None
    called = False
    if case.estimated_input_tokens > INPUT_LIMIT:
        issue = ("preflight", "over_estimated_input_budget")
    else:
        try:
            wire = ollama._encode_chat_request(f"{MODEL}:local", case.request, Arm4Output)
            request_sha256 = sha256(wire)
            called = True
            async with asyncio.timeout(TIMEOUT):
                response = await adapter.generate(case.request, Arm4Output)
            if not isinstance(response, LLMResponse):
                raise LLMResponseError("schema")
            metadata = LLMMetadata.model_validate(response.metadata, strict=True)
            output = Arm4Output.model_validate(response.output, strict=True)
            answer_sha256 = sha256(canonical(output.model_dump(mode="json")))
            if metadata.model != MODEL:
                raise InvalidReferences("unexpected_model")
            _checked_references(case, output)
        except LLMTimeoutError as exc:
            issue = ("timeout", f"timeout_{exc.stage}")
        except TimeoutError:
            issue = ("timeout", "timeout_total")
        except LLMGenerationInterruptedError as exc:
            metadata = exc.metadata
            issue = ("response", "partial_generation")
        except LLMResponseError as exc:
            metadata = exc.metadata
            issue = ("response", f"invalid_{exc.stage}")
        except LLMError as exc:
            issue = ("adapter", type(exc).__name__)
        except ValidationError:
            issue = ("response", "invalid_adapter_types")
        except InvalidReferences as exc:
            issue = ("references", str(exc))

    metrics = _metrics(called, metadata, perf_counter() - started)
    if issue is None and metrics["usage_issues"]:
        over_budget = any(code.startswith("over_") for code in metrics["usage_issues"])
        issue = ("usage", "over_actual_budget" if over_budget else "missing_token_metrics")

    eligible = output if issue is None else None
    attempt = _attempt(eligible)
    targets = _target_rows(case, eligible, issue[1] if issue else None)
    missing = _missing(attempt, targets)
    if issue is None and missing:
        issue = ("response", "partial_output")
    return {
        "case_id": case.case_id,
        "assessment_event_id": case.event_id,
        "operation_id": case.operation_id,
        "arm": 4,
        "repeat": repeat,
        "status": "technical_failure" if issue else "produced",
        "stage": issue[0] if issue else None,
        "error_code": issue[1] if issue else None,
        "adapter_called": called,
        "prompt_sha256": case.prompt_sha256,
        "request_sha256": request_sha256,
        "estimated_input_tokens": case.estimated_input_tokens,
        "answer_sha256": answer_sha256,
        "metrics": metrics,
        "attempt": attempt,
        "targets": targets,
        "missing_fields": missing,
        "current_classifications": None,
        # Reference-checked replies with unusable measurements remain available for audit.
        "unscored_output": output.model_dump(mode="json")
        if issue and issue[0] == "usage" and output is not None
        else None,
    }


def registered_projections(path: Path) -> list[Projection]:
    cases = projection.load_inputs(path)["cases"]
    if tuple(case["case_id"] for case in cases) != EXPECTED_CASES:
        raise ValueError("unregistered_case_order")
    return [projection.project(case) for case in cases]


async def run(cases: list[Projection], adapter: Adapter) -> list[dict]:
    if tuple(case.case_id for case in cases) != EXPECTED_CASES:
        raise ValueError("unregistered_dispatch_schedule")
    if len(cases) * len(REPEATS) > MAX_CALLS:
        raise ValueError("dispatch_cap_exceeded")
    return [await dispatch(case, repeat, adapter) for repeat in REPEATS for case in cases]


def _file_record(data: bytes) -> dict:
    return {"sha256": sha256(data), "bytes": len(data)}


def _publish(directory: Path, name: str, data: bytes) -> None:
    temp = directory / f".{name}.tmp"
    with temp.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(temp, directory / name)
    temp.unlink()


def _manifest(settings: OllamaSettings, digest: str, runtime: str) -> dict:
    policy = ROOT / "src/security_engine/engines/aggregation/risk/synthetic.py"
    sources = (Path(__file__), Path(projection.__file__), Path(ollama.__file__), policy)
    return {
        "document_type": "fixed_pilot_arm4_manifest",
        "dataset_id": "phase673-fixed-pilot",
        "dataset_version": "1.0.0",
        "schema_version": 1,
        "arm": 4,
        "status": "executed",
        "inputs_sha256": projection.INPUT_SHA256,
        "system_prompt_sha256": sha256(projection.SYSTEM.encode("utf-8")),
        "response_schema_sha256": sha256(canonical(Arm4Output.model_json_schema())),
        "source_sha256": {
            str(path.relative_to(ROOT)): sha256(path.read_bytes()) for path in sources
        },
        "policy": {"profile": "synthetic-v1", "version": 1, "source_revision": "5259e1a73d10"},
        "model": {
            "tag": settings.model,
            "requested_tag": f"{settings.model}:local",
            "digest": digest,
            "daemon_runtime": runtime,
            "digest_and_runtime_source": "caller_local_manifest",
            "python_version": platform.python_version(),
            "httpx_version": version("httpx"),
            "pydantic_version": version("pydantic"),
        },
        "settings": settings.model_dump(mode="json")
        | {
            "options": {
                "num_gpu": 0,
                "num_ctx": CONTEXT_LIMIT,
                "num_predict": OUTPUT_LIMIT,
                "temperature": 0,
            },
            "stream": False,
            "think": False,
            "truncate": False,
            "shift": False,
            "seed": None,
            "seed_support": "unverified_by_pinned_adapter",
            "retries": 0,
        },
        "budget": {
            "preflight_input_tokens": INPUT_LIMIT,
            "output_tokens": OUTPUT_LIMIT,
            "context_tokens": CONTEXT_LIMIT,
            "request_seconds": TIMEOUT,
            "max_generation_requests": MAX_CALLS,
            "preflight_estimator": "sum_utf8_message_bytes_plus_256_chat_template_reserve",
            "actual_usage": "prompt_eval_count_and_eval_count; cache metrics recorded separately",
        },
        "repeat_order": list(REPEATS),
        "case_order": list(EXPECTED_CASES),
        "prompt_serialization": "UTF-8 JSON, compact separators, sorted keys, trailing LF",
        "unsupported_fields": list(UNSUPPORTED),
        "scorer_executed": False,
    }


def _seal(
    directory: Path,
    cases: list[Projection],
    rows: list[dict],
    manifest: dict,
    *,
    generation_attempts: int,
) -> None:
    adapter_attempts = sum(row["adapter_called"] for row in rows)
    if not 0 <= generation_attempts <= adapter_attempts <= MAX_CALLS:
        raise ValueError("invalid_attempt_counts")
    if (directory / "manifest.json").exists():
        raise FileExistsError("arm4_seal_already_exists")
    predictions = {
        "document_type": "fixed_pilot_arm4_predictions",
        "dataset_id": manifest["dataset_id"],
        "dataset_version": manifest["dataset_version"],
        "schema_version": manifest["schema_version"],
        "inputs_sha256": manifest["inputs_sha256"],
        "predictions": rows,
    }
    log_keys = (
        "case_id",
        "assessment_event_id",
        "arm",
        "repeat",
        "status",
        "stage",
        "error_code",
        "adapter_called",
        "prompt_sha256",
        "request_sha256",
        "estimated_input_tokens",
    )
    files = {
        "predictions.json": canonical(predictions),
        "bindings.json": canonical({case.case_id: case.bindings for case in cases}),
        "run.jsonl": b"".join(
            canonical(
                {key: row[key] for key in log_keys}
                | {
                    "input_tokens": row["metrics"]["input_tokens"],
                    "output_tokens": row["metrics"]["output_tokens"],
                    "usage_issues": row["metrics"]["usage_issues"],
                }
            )
            for row in rows
        ),
    }
    for name, data in files.items():
        _publish(directory, name, data)
    _publish(
        directory,
        "manifest.json",
        canonical(
            manifest
            | {
                "artifacts": {name: _file_record(data) for name, data in files.items()},
                "adapter_attempts": adapter_attempts,
                "generation_attempts": generation_attempts,
                "technical_failures": sum(row["status"] == "technical_failure" for row in rows),
            }
        ),
    )


class ReplayAdapter:
    """Return measured JSON with the exact target IDs and deliberately null judgments."""

    def __init__(self, cases: list[Projection]) -> None:
        self._cases = {case.prompt_sha256: case for case in cases}
        self.calls: list[str] = []

    async def generate(
        self, request: LLMRequest, response_model: type[Arm4Output]
    ) -> LLMResponse[Arm4Output]:
        digest = sha256(canonical(projection.request_document(request)))
        self.calls.append(digest)
        case = self._cases[digest]
        data = {"a": None, "t": [[key, None, None, None, None] for key in case.targets]}
        return LLMResponse[Arm4Output](
            output=response_model.model_validate_json(canonical(data)),
            metadata=LLMMetadata(
                model=MODEL,
                elapsed_seconds=0.0,
                input_tokens=case.estimated_input_tokens,
                output_tokens=0,
            ),
        )


async def _execute(
    args: argparse.Namespace,
    cases: list[Projection],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    settings = OllamaSettings(model=MODEL, timeout_seconds=TIMEOUT)
    manifest = _manifest(settings, args.model_digest, args.daemon_runtime)
    for parent in args.output_dir.resolve().parents:
        if (parent / "manifest.json").is_file() and (parent / "predictions.json").is_file():
            raise ValueError("arm4_output_inside_existing_seal")
    args.output_dir.mkdir(mode=0o700)
    if transport is None:
        transport = httpx.AsyncHTTPTransport(
            trust_env=False,
            retries=0,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
        )
    tracked = GenerationAttemptTransport(transport)
    async with OllamaClient(settings, transport=tracked) as adapter:
        rows = await run(cases, adapter)
    _seal(args.output_dir, cases, rows, manifest, generation_attempts=tracked.generation_attempts)
    return int(any(row["status"] == "technical_failure" for row in rows))


async def _replay(cases: list[Projection]) -> int:
    adapter = ReplayAdapter(cases)
    rows = await run(cases, adapter)
    expected = [case.prompt_sha256 for _ in REPEATS for case in cases]
    if adapter.calls != expected or any(row["error_code"] != "partial_output" for row in rows):
        raise ValueError("offline_replay_failed")
    print(
        json.dumps(
            {
                "replayed": len(rows),
                "requests": adapter.calls[: len(cases)],
                "estimated_input_tokens": [case.estimated_input_tokens for case in cases],
            }
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--replay", action="store_true")
    mode.add_argument("--execute", action="store_true")
    parser.add_argument("--inputs", type=Path, default=ROOT / "scripts/phase673_pilot_inputs.json")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--model-digest")
    parser.add_argument("--daemon-runtime")
    args = parser.parse_args()
    if args.execute and not (
        args.output_dir
        and re.fullmatch(r"(?:sha256:)?[a-f0-9]{64}", args.model_digest or "")
        and args.daemon_runtime == ollama._OLLAMA_VERSION
    ):
        parser.error("execution requires a new --output-dir, --model-digest and --daemon-runtime")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        cases = registered_projections(args.inputs)
        return asyncio.run(_replay(cases) if args.replay else _execute(args, cases))
    except (OSError, ValueError, LLMError) as exc:
        print(f"arm4_run_failed:{type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
