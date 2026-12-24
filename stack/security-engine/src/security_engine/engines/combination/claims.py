"""Validate the two readings of a protected claim and reconcile their evidence."""

from __future__ import annotations

from collections import Counter
from itertools import groupby
from typing import NamedTuple

from security_engine.engines.classification.university_criteria import assess_verified_asset

from . import grounding, semantic
from .policy import report


def _span(text, q):
    if not q or q != q.strip() or text.count(q) != 1:
        raise ValueError("AMBIGUOUS_QUOTE")
    start = text.index(q)
    return start, start + len(q)


def _public(text, doc, answer, *, normalize, support, extra):
    _, source, predicate, *values = answer
    if source != doc.identifier:
        raise ValueError("WRONG_SOURCE")
    start, end = _span(text, predicate)
    parts = [p for p in doc.parts if p.kind not in ("sense", "suffix")]
    if len(parts) != len(values):
        raise ValueError("MISSING_ARGUMENT")
    if normalize and doc.membership == "group":
        positions = [i for i, p in enumerate(parts) if p.kind == "subject"]
        if Counter(values[i] for i in positions) != Counter(parts[i].quote for i in positions):
            raise ValueError("GROUP_MISMATCH")
        for i in positions:
            values[i] = parts[i].quote
    fields = []
    prev = None
    year = None
    for p, val in zip(parts, values, strict=True):
        if (
            normalize
            and p.kind in {"subject", "term", "value", "link"}
            and val
            and text.count(val) > 1
        ):
            if val != p.quote:
                raise ValueError("AMBIGUOUS_QUOTE")
            spans = [(i, i + len(val)) for i in range(len(text)) if text.startswith(val, i)]
        else:
            spans = [_span(text, val)]
        span = spans[0]
        if p.kind == "date":
            ref = grounding._date(p.quote, year)
            value = support.get(val)
            if value is None:
                value = grounding._input_date(val, prev[1] if prev and prev[0] <= span[0] else None)
            prev = span[1], value
            year = ref.year
            ok = value == ref
        elif p.kind == "krw":
            ok = (semantic.won(val) if normalize else grounding._krw(val)) == grounding._krw(
                p.quote
            )
        elif p.kind == "term":
            ok = val in (p.quote, p.quote.replace(" ", ""))
        else:
            ok = val == p.quote
        if not ok:
            raise ValueError("VALUE_MISMATCH")
        fields.extend(dict(role=p.role, kind=p.kind, quote=val, span=pos) for pos in spans)
    fields.sort(key=lambda f: f["span"])
    covered = [False] * len(text)
    for f in fields:
        a, b = f["span"]
        if any(covered[a:b]):
            raise ValueError("OVERLAP")
        covered[a:b] = [True] * (b - a)
    if not any(c.isalpha() and not covered[i] for i, c in enumerate(text) if start <= i < end):
        raise ValueError("NO_PREDICATE")
    if any(not covered[i] and not (c.isalpha() or c in " .,·。") for i, c in enumerate(text)):
        raise ValueError("UNBOUND_CONTENT")
    if normalize:
        for i in range(start, end):
            covered[i] = True
        if extra:
            if len(extra) < 3 or extra[:2] != answer[:2]:
                raise ValueError("ADDITIONAL_DISSENT")
            for q in extra[2:]:
                a, b = _span(text, q)
                covered[a:b] = [True] * (b - a)
        if not covered[len(text) - len(text.lstrip())]:
            raise ValueError("UNBOUND_LEADING_SCOPE")
        # Every sentence must contain at least one cited argument or predicate.
        # A period within a bound value (decimal, e-mail) is not a separator.
        first = 0
        for i in range(len(text) + 1):
            if i < len(text) and not (
                text[i] in ".。"
                and (text[i] == "。" or i + 1 == len(text) or text[i + 1].isspace())
            ):
                continue
            if text[first:i].strip() and not any(covered[first:i]):
                raise ValueError("UNCITED_SENTENCE")
            first = i + 1
    return fields


def _claim(answer):
    _, asset, person, context, value, private = answer
    return semantic.ItemClaim(
        asset=asset,
        person=person,
        context=context,
        value=value,
        nonpublic=private,
        state="asserted",
    )


def _protected_pair(text, base, left, right, normalize):
    a, b = _claim(left), _claim(right)
    if normalize and a.nonpublic and b.nonpublic:
        # Accept a shared, explicitly quoted privacy qualifier only when each
        # reading independently has disjoint private, context and value spans.
        for claim in (a, b):
            if semantic.apply_claims(text, base, [claim])["grade"] != "S":
                raise ValueError("PRIVATE_UNVERIFIED")
        x, y = [_span(text, c.nonpublic) for c in (a, b)]
        short = min((x, y), key=lambda z: z[1] - z[0])
        if short[0] < max(x[0], y[0]) or short[1] > min(x[1], y[1]):
            raise ValueError("PRIVATE_DISAGREEMENT")
        private = text[slice(*short)]
        a, b = (c.model_copy(update={"nonpublic": private}) for c in (a, b))
    hit = semantic._check(text, a, b)
    return semantic._describe(dict(report([hit]), classifier=base["classifier"], issues=[]))


def inspect_pair(
    text, base, sources, left, right, *, normalize=True, calendar=None, extra=None, terminal=None
):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        if not all(
            type(r) is list and len(r) >= 2 and all(type(q) is str for q in r)
            for r in (left, right)
        ):
            raise ValueError("INVALID_REVIEW")
        if left[0] != right[0]:
            raise ValueError("DISSENT")
        if left[0] == "S":
            return _protected_pair(text, base, left, right, normalize)
        if left[0] != "O":
            raise ValueError("NO_PUBLIC_CONSENSUS")
        if left[1] != right[1]:
            raise ValueError("SOURCE_DISAGREEMENT")
        doc = next(
            (d for d in grounding.candidates(text, sources) if d.identifier == left[1]), None
        )
        if not doc:
            raise ValueError("NO_REFERENCE")
        if normalize:
            if not isinstance(terminal, dict) or set(terminal) != {"a", "b"}:
                raise ValueError("TERMINAL_REQUIRED")
            for answer in terminal.values():
                if type(answer) is not list or len(answer) != 2 or answer[0] != doc.identifier:
                    raise ValueError("TERMINAL_DISSENT")
                quote = answer[1]
                _, stop = _span(text, quote)
                if not any(c.isalnum() for c in quote) or text[stop:].strip() not in (
                    "",
                    ".",
                    "。",
                ):
                    raise ValueError("UNBOUND_END")
        support = {}
        if normalize and calendar and doc.asset == "SCH-24":
            support = date_support(text, calendar["a"], calendar["b"])
            if any(list(support) != r[-2:] for r in (left, right)):
                raise ValueError("WRONG_INTERVAL")
        if extra is not None and (set(extra) != {"a", "b"} or not all(extra.values())):
            raise ValueError("INCOMPLETE_SCOPE")
        first, second = (
            _public(
                text,
                doc,
                r,
                normalize=normalize,
                support=support,
                extra=extra[k] if extra else None,
            )
            for k, r in zip("ab", (left, right), strict=True)
        )
        if first != second:
            raise ValueError("BINDING_DISAGREEMENT")
        people = [p.quote for p in doc.parts if p.kind == "subject"]
        amount = next((p.role for p in doc.parts if p.kind == "krw"), "none")
        frame = grounding.Frame(
            mode="asserted", people=people, membership=doc.membership, amount_basis=amount
        )
        result = grounding.assess(text, base, doc, first, frame, "DUAL_SHADOW", None)
        result["hits"][0]["predicates"] = [left[2], right[2]]
        return result
    except (IndexError, ValueError, TypeError, KeyError, AttributeError) as exc:
        reason = str(exc)
        if not reason.isascii() or not reason.replace("_", "").isalpha() or not reason.isupper():
            reason = "INVALID_REVIEW"
        return dict(base, issues=[reason], hold_reason="UNVERIFIED_EVIDENCE")


def date_support(text, left, right):
    """Bind an omitted month to an explicit date without inferring from policy."""
    if (
        len(left) != 6
        or len(right) != 6
        or left[:5] != right[:5]
        or left[0] != "O"
        or left[3] != "same_month"
    ):
        raise ValueError("DATE_DISSENT")
    for row in (left, right):
        _span(text, row[5])
    spans = sorted((_span(text, q), i, q) for i, q in enumerate(left[1:3]))
    (a, ai, full), (b, bi, short) = spans
    m = _span(text, left[4])
    if not a[1] <= m[0] < m[1] <= b[0] or text[m[1] : b[0]].strip():
        raise ValueError("DATE_SCOPE")
    base = grounding._date(full)
    resolved = grounding._input_date(short, base)
    if (base.year, base.month) != (resolved.year, resolved.month):
        raise ValueError("DATE_SCOPE")
    original = text[m[0] : b[1]]
    out = [None, None]
    out[ai] = (full, base)
    out[bi] = (original, resolved)
    if out[0][1] > out[1][1]:
        raise ValueError("DATE_ORDER")
    return dict(out)


def _paired_record(text, base, left, right):
    # A name is not a mandatory fact for an applicant number. Conversely, a
    # security record requires actual detail, in addition to its type.
    a, b = _claim(left), _claim(right)
    if a != b or a.asset not in {"ADM-05", "IT-03", "IT-04"}:
        raise ValueError("DETAIL_DISSENT")
    context = semantic._span(text, a.context)
    val = semantic._span(text, a.value)
    if not semantic._apart(context, val) or not any(c.isalpha() for c in a.context):
        raise ValueError("DETAIL_CONTEXT")
    if a.asset == "ADM-05":
        if a.person or a.nonpublic or not any(c.isdecimal() for c in a.value):
            raise ValueError("IDENTIFIER")
        # Do not accept a fragment of a structured identifier.
        lo, hi = val
        if any(
            c.isascii() and (c.isalnum() or c in "-_")
            for c in (text[max(0, lo - 1) : lo] + text[hi : hi + 1])
        ):
            raise ValueError("IDENTIFIER_FRAGMENT")
    elif not any(c.isalnum() for c in a.value):
        raise ValueError("MISSING_DETAIL")
    if a.asset == "IT-04" and not semantic._apart(context, semantic._span(text, a.person)):
        raise ValueError("IDENTITY_CONTEXT")
    if a.asset == "IT-03" and not a.nonpublic:
        raise ValueError("MISSING_RESTRICTION")
    refs = [semantic._span(text, q) for q in (a.context, a.value, a.person, a.nonpublic) if q]
    for (_, end), (start, _) in zip(sorted(refs)[:-1], sorted(refs)[1:], strict=True):
        if any(c in ".!?。！？\n" for c in text[end:start]):
            raise ValueError("SEPARATE_RECORD")
    item = semantic.policies()[0].asset(a.asset)
    hit = semantic._assess(
        text, item, a, val, [context, context], bool(a.nonpublic), paired_detail=True
    )
    return semantic._describe(dict(report([hit]), classifier=base["classifier"], issues=[]))


def _record_only(text, base, left, right):
    # Two different spans can support protection of the same record without
    # establishing its exact value. Never use this evidence as a join value.
    a, b = _claim(left), _claim(right)
    if (
        not a.person
        or a.asset != b.asset
        or a.person != b.person
        or a.context != b.context
        or a.nonpublic
        or b.nonpublic
        or any(c.isdecimal() for c in a.value + b.value)
    ):
        raise ValueError("RECORD_DISSENT")
    small, large = sorted((a.value, b.value), key=len)
    if (
        not large.startswith(small)
        or not any(c.isalpha() for c in small)
        or not semantic._apart(semantic._span(text, a.context), semantic._span(text, large))
        or any(c in large for c in ".!?。！？\n")
    ):
        raise ValueError("RECORD_BOUNDARY")
    # Not enough evidence to confirm the exact predicate. Only the record type,
    # person and the common context are used for the protective decision.
    for claim in (a, b):
        semantic._check(text, claim, claim)
    hit = semantic._check(text, a, a)
    hit.update(
        reason="PROTECTED_RECORD_ONLY",
        span=(0, len(text)),
        quote=text,
        value_verified=False,
        citations=[a.value, b.value],
    )
    return semantic._describe(dict(report([hit]), classifier=base["classifier"], issues=[]))


def inspect(text, base, sources, left, right, *, terminal=None, enhanced=True):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        if not all(type(x) is list and x and all(type(v) is str for v in x) for x in (left, right)):
            raise ValueError("FORMAT")
        if left[0] != right[0]:
            raise ValueError("DISSENT")
        if left[0] == "S":
            if enhanced and left[1] in {"ADM-05", "IT-03", "IT-04"}:
                return _paired_record(text, base, left, right)
            try:
                return _protected_pair(text, base, left, right, True)
            except ValueError as e:
                if not enhanced or str(e) != "BOUNDARY_CONFLICT":
                    raise
                return _record_only(text, base, left, right)
        if left[0] == "H":
            raise ValueError("REVIEW_REQUIRED")
        if len(left) != 4 or len(right) != 4 or left[:3] != right[:3]:
            raise ValueError("SOURCE_DISSENT")
        (doc,) = [d for d in sources if d.identifier == left[0] and d.campus]
        if tuple(left[1:3]) != doc.campus[:2]:
            raise ValueError("SOURCE_CONFLICT")
        slots = [p.quote for p in doc.parts if p.kind != "sense"]
        # The reviewer selects a source, but the host must locate every
        # unchanged argument in the original message. Never insert a value.
        for q in slots:
            semantic._span(text, q)
        # A known longer label must not be consumed as a short prefix plus
        # unverified prose. Check source vocabulary, not Korean suffixes.
        for part in doc.parts:
            if part.kind not in {"subject", "link", "anchor", "value"}:
                continue
            for other in sources:
                if not other.campus:
                    continue
                for p in other.parts:
                    if (
                        p.role == part.role
                        and p.quote != part.quote
                        and part.quote in p.quote
                        and p.quote in text
                    ):
                        raise ValueError("TRUNCATED_ARGUMENT")
        # Preserve terminal scope checks and dual assessment from the existing engine.
        return inspect_pair(
            text,
            base,
            sources,
            ["O", doc.identifier, left[3], *slots],
            ["O", doc.identifier, right[3], *slots],
            normalize=True,
            terminal=terminal,
        )
    except (ValueError, TypeError, IndexError, KeyError) as exc:
        issue = str(exc)
        if not issue.isascii() or not issue.replace("_", "").isalpha() or not issue.isupper():
            issue = "INVALID_EVIDENCE"
        return dict(base, issues=[issue], hold_reason="UNVERIFIED_EVIDENCE")


class Review(NamedTuple):
    answer: list
    context: tuple[int, str] | None = None


def _numbers(quote):
    return Counter("".join(chars) for numeric, chars in groupby(quote, str.isdecimal) if numeric)


def _rows(answer):
    if not isinstance(answer, list) or not answer:
        raise ValueError("EMPTY_REVIEW")
    rows = answer if isinstance(answer[0], list) else [answer]
    if len(rows) > 32 or any(not isinstance(r, list) or not r for r in rows):
        raise ValueError("FORMAT")
    if len(rows) > 1 and any(r[0] != "S" for r in rows):
        raise ValueError("MIXED_REVIEW")
    return rows


def _protected(text, base, left, right):
    """Allow differences of citation width only after separate proof checks."""
    initial = inspect(text, base, (), left, right)
    if initial["grade"] or len(left) != 6 or len(right) != 6 or left[:3] != right[:3]:
        return initial
    if left[5] != right[5] or _numbers(left[4]) != _numbers(right[4]):
        return initial
    if not (left[4] in right[4] or right[4] in left[4]):
        return initial
    proofs = [inspect(text, base, (), v, v) for v in (left, right)]
    if any(p["grade"] != "S" for p in proofs):
        return initial
    a, b = [v["hits"][0] for v in proofs]
    # Subject and context can have different roles in different readings.
    # For required student evidence the actual role text must intersect.
    if "student_context_verified" in a["checked"] and semantic._apart(
        a["context"][0], b["context"][0]
    ):
        return initial
    if a["identity"] != b["identity"] or a["checked"] != b["checked"]:
        return initial
    a["paired_evidence"] = [left[3:], right[3:]]
    if left[4] != right[4]:
        a.update(
            value_verified=False, reason="PROTECTED_RECORD_ONLY", quote=text, span=(0, len(text))
        )
    return proofs[0]


def individual(text, base, docs, left, right, *, strict=True):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        if left[0] != right[0]:
            raise ValueError("READER_DISAGREEMENT")
        if left[0] == "S" and not strict:
            return _protected(text, base, left, right)
        if left[0] != "O":
            return inspect(text, base, (), left, right)
        if len(left) != 4 or len(right) != 4 or left[1] != right[1]:
            raise ValueError("PUBLICATION_DISAGREEMENT")
        (doc,) = [
            d
            for d in docs
            if d.identifier == left[1]
            and d.provenance == "host"
            and not d.join_profile
            and not d.campus
            and d.parts == (grounding.Part("notice", "anchor", d.text),)
        ]
        if _numbers(text) != _numbers(doc.text):
            raise ValueError("NUMBER_MISMATCH")
        citations = []
        for _, _, phrase, authority in (left, right):
            if not all(any(c.isalpha() for c in q) for q in (phrase, authority)):
                raise ValueError("EMPTY_CITATION")
            citations.append(
                dict(
                    input_span=semantic._span(text, phrase),
                    approval_span=semantic._span(doc.text, authority),
                    phrase=phrase,
                    approval=authority,
                )
            )
        # No role, person, outcome or edge is pre-recorded in this source.
        frame = grounding.Frame(mode="asserted", people=[], membership="none", amount_basis="none")
        return grounding.assess(text, base, doc, [], frame, "PAIRED_PROSE_SHADOW", citations)
    except (TypeError, IndexError, ValueError, AttributeError) as exc:
        cause = str(exc) if str(exc).isupper() else "INVALID_PUBLIC_EVIDENCE"
        return dict(base, issues=[cause], hold_reason="UNVERIFIED_EVIDENCE")


def locate(lines, refs, quote):
    if not isinstance(quote, str) or not quote.strip():
        raise ValueError("EMPTY_QUOTE")
    matches = [n for n in refs if quote in lines[n - 1]]
    if len(matches) != 1:
        raise ValueError("AMBIGUOUS_SOURCE")
    n = matches[0]
    return n, *semantic._span(lines[n - 1], quote)


def _result(lines, refs, value):
    if isinstance(value, str):
        loc = locate(lines, refs, value)
        return value, [loc]
    if not isinstance(value, list) or len(value) != 3 or value[0] != "차액":
        raise ValueError("UNSUPPORTED_DERIVATION")
    _, total, paid = value
    locs = [locate(lines, refs, q) for q in (total, paid)]
    result = semantic.won(total) - semantic.won(paid)
    if locs[0][0] == locs[1][0] or result <= 0:
        raise ValueError("INVALID_DIFFERENCE")
    return f"{result}원", locs


def _evidence(lines, row, context, strict):
    tag, asset, person, value, refs, reason = row
    if (
        tag != "S"
        or not isinstance(refs, list)
        or not isinstance(reason, str)
        or not reason.strip()
        or any(type(n) is not int or not 1 <= n <= len(lines) for n in refs)
        or len(refs) != len(set(refs))
        or len(refs) < 2
        or len(lines) not in refs
    ):
        raise ValueError("BAD_REFERENCE")
    catalog, _ = semantic.policies()
    item = catalog.asset(asset)
    if not item or item.baseline_grade.value != "S" or "person_linked" not in item.required_facts:
        raise ValueError("OUT_OF_SCOPE")
    if strict:
        names = [locate(lines, refs, person)]
    else:
        names = [
            locate(lines, [n], person) for n in sorted(refs) if person and person in lines[n - 1]
        ]
        if not names:
            raise ValueError("MISSING_PERSON")
    output, locs = _result(lines, refs, value)
    if any(n == name[0] for n, _, _ in locs for name in names):
        raise ValueError("NOT_DISTRIBUTED")
    facts = set(catalog.asset_common_facts) | {"person_linked"}
    additional = set(item.required_facts) - facts
    citation = None
    if additional:
        if (
            not context
            or len(additional) != 1
            or not additional <= {"student_context_verified", "security_detail_verified"}
        ):
            raise ValueError("MISSING_CONTEXT")
        n, q = context
        if type(n) is not int or n not in refs or not any(c.isalpha() for c in q):
            raise ValueError("INVALID_CONTEXT")
        citation = (n, *semantic._span(lines[n - 1], q))
        if citation in names:
            raise ValueError("NAME_ONLY")
        facts.update(additional)
    grade = assess_verified_asset(catalog, asset, frozenset(facts), profile="baseline")
    if not grade.recommended_grade or grade.recommended_grade.value != "S":
        raise ValueError("MISSING_FACTS")
    return dict(
        grade="S",
        asset=asset,
        person=person,
        value=output,
        refs=sorted(refs),
        name=item.name_ko,
        checked=sorted(facts),
        candidate=item.team_draft_grade.value,
        person_spans=names,
        locations=locs,
        context=citation,
        citation=value,
        reason=reason,
        basis="PAIRED_PROSE",
        review_required=True,
    )


def resolve(lines, left, right, *, strict=True):
    """Require independent decisions and literal evidence from the actual delivered prefix."""
    try:
        if left.answer == right.answer == ["O"]:
            return [], []
        aa, bb = _rows(left.answer), _rows(right.answer)
        if aa[0][0] == "H" and bb[0][0] == "H":
            return [], ["UNCERTAIN"]
        if aa[0][0] != "S" or bb[0][0] != "S":
            raise ValueError("READER_DISAGREEMENT")
        a = [_evidence(lines, r, left.context, strict) for r in aa]
        b = [_evidence(lines, r, right.context, strict) for r in bb]
        return _reconcile(a, b, strict, lines)
    except (TypeError, IndexError, ValueError, KeyError, AttributeError) as exc:
        return [], [str(exc) if str(exc).isupper() else "INVALID_EVIDENCE"]


def _aligned(x, y, lines):
    if x == y:
        return True
    if not x or not y or x[0] != y[0]:
        return False
    n, i, j = x
    _, lo, hi = y
    if not (i <= lo < hi <= j or lo <= i < j <= hi):
        return False
    # Numerical evidence must agree exactly, including its unit.
    t = lines[n - 1]
    return not _numbers(t[min(i, lo) : max(j, hi)])


def _same(x, y, strict, lines):
    if any(x[k] != y[k] for k in ("asset", "person", "person_spans", "refs")):
        return False
    if strict:
        return all(x[k] == y[k] for k in ("value", "context", "locations", "citation"))
    if not _aligned(x["context"], y["context"], lines):
        return False
    if len(x["locations"]) != len(y["locations"]):
        return False
    return all(_aligned(u, v, lines) for u, v in zip(x["locations"], y["locations"], strict=True))


def _reconcile(a, b, strict, lines):
    if len(a) != len(b):
        raise ValueError("COUNT_MISMATCH")
    signals = []
    for row in a:
        same = [m for m in b if _same(row, m, strict, lines)]
        if len(same) != 1:
            raise ValueError("DIFFERENT_CITATIONS")
        b.remove(same[0])
        # Preserve both interpretations. Neither wording becomes an exact
        # value when they agree only on record attribution.
        if row["value"] != same[0]["value"]:
            row.update(value=None, basis="PROTECTED_RECORD_ONLY")
        signals.append(dict(row, second=same[0]))
    return signals, []


def attach_protected_facts(session, text, row):
    if (
        row["stage"] == "INDIVIDUAL"
        and row["grade"] == "S"
        and any(h.get("kind") == "rule" for h in row["individual"]["hits"])
    ):
        # Retain rule findings even when two readers independently identify
        # a second, non-public record in the same passage.
        base = row["individual"]
        try:
            a, b = (read((text,)).review.answer for read in session.channels)
            if a[0] == b[0] == "S":
                extra = _protected(text, dict(base, hits=[], grade=None), a, b)
                if extra["grade"] == "S":
                    seen = {h["asset"] for h in base["hits"]}
                    base["hits"].extend(h for h in extra["hits"] if h["asset"] not in seen)
        except (TypeError, ValueError, KeyError, IndexError):
            pass
    return
