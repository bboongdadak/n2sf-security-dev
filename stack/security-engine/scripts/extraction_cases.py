"""Synthetic inputs shared by the Phase 5 demo and benchmark."""

import json
from dataclasses import dataclass
from pathlib import Path

PUBLIC_CASES = Path(__file__).with_name("extraction_cases.json")
LEGACY_CASES = Path(__file__).with_name("llm_evaluation_cases.json")
PHASE55_CASES = Path(__file__).with_name("phase55_cases.json")
PHASE57_CASES = tuple(
    Path(__file__).with_name(f"phase57_{split}_cases.json")
    for split in ("development", "evaluation")
)
Claim = tuple[str, str, str, str, str, bool]


@dataclass(frozen=True)
class Case:
    id: str
    split: str
    tags: tuple[str, ...]
    text: str
    entities: tuple[tuple[str, str], ...]
    attributes: tuple[Claim, ...]
    relations: tuple[Claim, ...]
    subject_offsets: tuple[tuple[str, int], ...] = ()


def load_cases() -> tuple[Case, ...]:
    legacy = json.loads(LEGACY_CASES.read_text(encoding="utf-8"))
    cases = list(_read_cases(PUBLIC_CASES))
    for row in legacy:
        gold = row["expected"]
        cases.append(
            Case(
                id=row["id"],
                split="legacy",
                tags=tuple(row["tags"]),
                text=row["text"],
                entities=tuple(
                    (item["name"], "department" if item["type"] == "team" else item["type"])
                    for item in gold["entities"]
                ),
                attributes=tuple(_legacy_claim(item, "value") for item in gold["attributes"]),
                relations=tuple(_legacy_claim(item, "object") for item in gold["relations"]),
            )
        )
    return tuple(cases)


def load_phase55_cases() -> tuple[Case, ...]:
    return _read_cases(PHASE55_CASES)


def load_phase57_cases() -> tuple[Case, ...]:
    return tuple(case for path in PHASE57_CASES for case in _read_cases(path))


def _read_cases(path: Path) -> tuple[Case, ...]:
    return tuple(
        Case(
            id=row["id"],
            split=row["split"],
            tags=tuple(row["tags"]),
            text=row.get("prefix", "") * row.get("repeat", 0) + row["text"],
            entities=tuple(map(tuple, row["entities"])),
            attributes=tuple(map(tuple, row["attributes"])),
            relations=tuple(map(tuple, row["relations"])),
            subject_offsets=tuple(row.get("subject_offsets", {}).items()),
        )
        for row in json.loads(path.read_text(encoding="utf-8"))
    )


def _legacy_claim(item: dict, object_key: str) -> Claim:
    return (
        item["subject"],
        "identifier" if item["predicate"] == "code" else item["predicate"],
        item[object_key],
        item["polarity"],
        item["certainty"],
        item["is_hypothetical"],
    )
