"""Catalog based protective decisions over cited, non-contiguous source spans."""

from collections import defaultdict
from collections.abc import Callable

from . import evidence as citations
from . import policy as grades
from .evidence import read_role, require, span
from .prompts import REVISION, project, validate

# Semantic review of personal outcomes. No code infers the field from Korean words.
# Other identifiers need their own format attestations. No release or C designation
# can be obtained from agreement between reviewers.
SUPPORTED = frozenset(("SCH-04", "SCH-17", "SCH-19", "SCH-11"))


def _sources(lines, signal, a, b):
    value_line, field, value = signal["key"]
    field_line = signal["field_line"]
    field_start, value_start = signal["positions"]
    person = signal["person"]
    identity = [
        span(lines, i, lines[i - 1].index(person), person)
        for i in signal["identity"]
        if lines[i - 1].count(person) == 1
    ]
    if not identity:
        # Repeated name is addressable only when both context quotations
        # independently anchor the same unique occurrence.
        i, offset = citations.name_anchor(a, person)
        require(
            i in signal["identity"] and (i, offset) == citations.name_anchor(b, person),
            "AMBIGUOUS_NAME",
        )
        identity = [span(lines, i, offset, person)]
    require(identity, "AMBIGUOUS_NAME")
    require(
        not (
            value_start + len(value) < len(lines[value_line - 1])
            and value[-1].isdigit()
            and lines[value_line - 1][value_start + len(value)].isdigit()
        ),
        "PARTIAL_NUMBER",
    )
    evidence = {
        "identity": identity,
        "field": span(lines, field_line, field_start, field),
        "value": span(lines, value_line, value_start, value),
        "context": [a["context"], b["context"]],
        "effect": sorted(set(signal["decision"])),
    }
    evidence["field_sources"] = [row.get("field_source", evidence["field"]) for row in (a, b)]
    return evidence


def _check_amount(a, b, evidence):
    asset_id = a["asset"]
    value = evidence["value"]["quote"]
    value_start = evidence["value"]["span"][0]
    unit = a["unit"]
    require(unit == b["unit"], "UNIT_DISAGREEMENT")
    amount_ok = value.endswith("원") and any(c.isdecimal() for c in value)
    if unit:
        require(asset_id in ("SCH-04", "SCH-19", "FIN-02", "HR-01"), "UNIT_SCOPE")
        if unit["kind"] == "words":
            amount_ok = (
                value.endswith("원")
                and len(value) > 1
                and all(c.isalpha() or c.isspace() for c in value)
            )
        else:
            source = unit["source"]
            unit_line = unit["line"]
            start, end = source["span"]
            require(
                a["trace"][unit_line - 1] in "IF"
                and (
                    source["ref"] != evidence["value"]["ref"]
                    or end <= value_start
                    or value_start + len(value) <= start
                ),
                "UNIT_SCOPE",
            )
            amount_ok = any(c.isdecimal() for c in value) and all(
                c.isdecimal() or c in "., " for c in value
            )
        require(amount_ok, "AMOUNT_UNVERIFIED")
        evidence["amount"] = unit
    return amount_ok


def _assess(rule, a, b, value, amount_ok):
    field_line = a["field_line"]
    asset_id = a["asset"]
    needed = grades.CAT["asset_common_facts"] + rule["required_facts"]
    # Both models attest semantic context; the code can check the provenance,
    # not the truth of an arbitrary natural-language claim.
    facts = {"person_linked", "asset_type_verified", "source_evidence_verified", "content_present"}
    if all(
        a["trace"][r["context_line"] - 1] in "IF" or r["context_line"] == field_line for r in (a, b)
    ):
        facts.add("student_context_verified")
    if asset_id == "SCH-11" and value.isascii() and value.isdigit() and 6 <= len(value) <= 12:
        facts.add("identifier_value_verified")
    missing = sorted(set(needed) - facts)
    if rule["runtime"]["kind"] == "policy_only":
        reason = "POLICY_ONLY"
    elif asset_id not in SUPPORTED:
        reason = "UNSUPPORTED_PROOF"
    elif missing:
        reason = "MISSING_FACTS"
    elif (
        asset_id == "SCH-04"
        or asset_id == "SCH-19"
        and any(c.isdecimal() for c in value)
        and value[-1].isdecimal()
    ) and not amount_ok:
        reason = "AMOUNT_UNVERIFIED"
    else:
        reason = "DUAL_EVIDENCE"
    return reason, sorted(set(needed) & facts), missing


def ground(lines, key, a, b):
    value_line, _, value, _ = key
    local = False
    if (
        a["field_line"] != value_line
        and a["context_line"] == b["context_line"] == value_line
        and a["person"] in lines[value_line - 1]
    ):
        i, offset = citations.name_anchor(a, a["person"])
        require((i, offset) == citations.name_anchor(b, b["person"]), "AMBIGUOUS_NAME")
        value_start = a["value_offset"]
        require(
            offset + len(a["person"]) <= value_start or value_start + len(value) <= offset,
            "OVERLAP",
        )
        local = True
    signal = citations.combine(lines, key, a, b, identity_in_value=local)
    asset_id = a["asset"]
    require(asset_id == b["asset"] and asset_id in grades.ASSETS, "ASSET_DISAGREEMENT")
    rule = grades.ASSETS[asset_id]
    require(a["baseline"] == b["baseline"] == rule["baseline_grade"], "BASELINE_MISMATCH")
    require(rule["baseline_grade"] == "S", "NO_AUTHORITY")
    value_start = signal["positions"][1]
    evidence = _sources(lines, signal, a, b)
    amount_ok = _check_amount(a, b, evidence)
    reason, checked, missing = _assess(rule, a, b, value, amount_ok)
    active = reason == "DUAL_EVIDENCE"
    hit = grades.record(
        asset_id,
        lines[value_line - 1],
        value_start,
        value_start + len(value),
        "원문 분산 근거 대조 · " + reason,
        verified=active,
    )
    hit["ref"] = f"문장{value_line}"
    hit["evidence"] = evidence
    signal.update(
        asset=asset_id,
        baseline=rule["baseline_grade"],
        team=rule["team_draft_grade"],
        checked=checked,
        missing=missing,
        reason=reason,
        evidence=evidence,
        report=grades.report([hit]),
    )
    return signal


def pair_set(packet, key, left, right):
    lines = packet["lines"]
    if len(left) == len(right) == 1:
        return [ground(lines, key, left[0], right[0])]
    require(
        packet["revision"] >= 2 and len(left) == len(right) > 1,
        "MISSING_OR_CONFLICT",
    )
    # A shared value is not a list of possible identities. Both roles must
    # separately assert every individual and exactly the same membership.
    forward, reverse = ({x["person"]: x for x in rows} for rows in (left, right))
    require(len(forward) == len(left) and forward.keys() == reverse.keys(), "GROUP_DISAGREEMENT")
    out = [ground(lines, key, forward[z], reverse[z]) for z in sorted(forward)]
    require(
        len(
            {
                (z["asset"], z["field_line"], tuple(z["positions"]), tuple(z["decision"]))
                for z in out
            }
        )
        == 1,
        "GROUP_CONFLICT",
    )
    require(
        all(item["evidence"].get("amount") == out[0]["evidence"].get("amount") for item in out),
        "GROUP_UNIT_CONFLICT",
    )
    for item in out:
        item["shared_with"] = sorted(forward.keys() - {item["person"]})
    return out


def align(lines, left, right):
    # Compare only one-to-one, co-located mentions. Do not guess synonyms
    # or align different occurrences, sources, candidates or time periods.
    pool = defaultdict(list)
    for key in left.keys() | right.keys():
        n, _, v, o = key
        pool[n, v, o].append(key)
    for keys in pool.values():
        if len(keys) != 2:
            continue
        ka, kb = sorted(keys, key=lambda key: key not in left)
        if ka in right or kb in left or len(left[ka]) != 1 or len(right[kb]) != 1:
            continue
        a, b = left[ka][0], right[kb][0]
        if any(a[x] != b[x] for x in ("asset", "person", "field_line", "value_offset")):
            continue
        m = a["field_line"]
        x, y = a["field_offset"], b["field_offset"]
        u, w = ka[1], kb[1]
        if x <= y and y + len(w) <= x + len(u) and u.count(w) == 1:
            target, start = ka, x
        elif y <= x and x + len(u) <= y + len(w) and w.count(u) == 1:
            target, start = kb, y
        else:
            continue
        del left[ka], right[kb]
        for dest, row, k in ((left, a, u), (right, b, w)):
            row["field_source"] = span(lines, m, row["field_offset"], k)
            row["field_offset"] = start
            dest[target] = [row]


def evaluate(packet):
    """Validate a recorded A/B review without performing I/O."""
    require(type(packet) is dict and set(packet) == {"lines", "revision", "answers"}, "PACKET")
    lines = packet["lines"]
    project(lines, "a", packet["revision"])
    return _verify(packet, [grades.classify(s) for s in lines])


def analyze(lines: list[str], *, reviewer: Callable[[list[str]], dict[str, str]]) -> dict:
    """Classify a synthetic history and verify the two supplied, independent reviews.

    reviewer receives a copy of the ordered lines and returns {"a": str, "b": str}.
    No I/O, persistence or delivery is selected by the engine.
    """
    validate(lines)
    lines = list(lines)
    inputs = [grades.classify(s) for s in lines]
    answers = reviewer(lines.copy())
    return _verify({"lines": lines, "revision": REVISION, "answers": answers}, inputs)


def _verify(packet, inputs):
    lines = packet["lines"]
    result = {"inputs": inputs, "signals": [], "held": [], "facts": []}
    errors = defaultdict(list)
    try:
        require(type(packet["answers"]) is dict and set(packet["answers"]) == {"a", "b"}, "PAIR")
        a, b = (read_role(packet, role, errors) for role in "ab")
    except (ValueError, IndexError, TypeError, KeyError) as exc:
        result["held"].append({"reason": str(exc), "key": []})
    else:
        for (n, v), issues in sorted(errors.items()):
            result["held"].append({"key": [n, v], "reason": "INVALID_EVIDENCE", "issues": issues})
        align(lines, a, b)
        keys = a.keys() | b.keys()
        used = defaultdict(set)
        for key in keys:
            for row in a.get(key, []) + b.get(key, []):
                used[key[0], row["value_offset"]].add(key)
        for key in sorted(keys):
            n, _, v, _ = key
            if (n, v) in errors:
                continue
            try:
                require(a[key] and b[key], "MISSING_OR_CONFLICT")
                require(len(used[n, a[key][0]["value_offset"]]) == 1, "COMPETING_FIELDS")
                result["signals"].extend(pair_set(packet, key, a[key], b[key]))
            except ValueError as exc:
                result["held"].append({"key": list(key), "reason": str(exc)})
    reports = [s["report"] for s in result["signals"]]
    result["summary"] = grades.cumulative(inputs, reports, False)
    result["summary"]["new_protection"] = result["summary"]["before"] is None and any(
        r["grade"] for r in reports
    )
    result["summary"]["review_needed"] = bool(
        result["held"] or any(not r["grade"] for r in reports) or not reports
    )
    return result
