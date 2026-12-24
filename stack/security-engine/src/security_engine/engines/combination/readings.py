"""Bind reviewers’ citations to public text, roles and actual eligibility."""

from dataclasses import dataclass

from security_engine.engines.classification.university_criteria import assess_verified_asset

from . import claims, grounding, semantic
from .codec import digest


@dataclass(frozen=True)
class Support:
    source: str
    phrase: str
    citation: str
    message_span: tuple[int, int]
    source_span: tuple[int, int]


def _plain(doc):
    return (
        doc.provenance == "host"
        and not doc.join_profile
        and not doc.campus
        and doc.parts == (grounding.Part("notice", "anchor", doc.text),)
    )


def _support(text, docs, answer):
    if not isinstance(answer, list) or not 2 <= len(answer) <= 9 or answer[0] != "O":
        raise ValueError("INCOMPLETE_REVIEW")
    evidence = {}
    for row in answer[1:]:
        if not isinstance(row, list) or len(row) != 3 or not all(type(q) is str for q in row):
            raise ValueError("CITATION_FORMAT")
        key, phrase, quote = row
        if key in evidence:
            raise ValueError("DUPLICATE_AUTHORITY")
        doc = docs.get(key)
        if not doc or not _plain(doc):
            raise ValueError("UNKNOWN_AUTHORITY")
        if not all(any(c.isalpha() for c in q) for q in (phrase, quote)):
            raise ValueError("EMPTY_CITATION")
        member = Support(
            key, phrase, quote, semantic._span(text, phrase), semantic._span(doc.text, quote)
        )

        evidence[key] = member
    # A second unquoted sentence must not inherit evidence from the first.
    start = 0
    for stop, char in enumerate(text + "\n"):
        if char not in ".?!。！？;\n":
            continue
        if any(c.isalnum() for c in text[start:stop]) and not any(
            any(
                c.isalnum()
                for c in text[max(start, x.message_span[0]) : min(stop, x.message_span[1])]
            )
            for x in evidence.values()
        ):
            raise ValueError("UNCITED_STATEMENT")
        start = stop + 1

    # An overlapping quote can legitimately span two authorities. Match every
    # digit run at its real offset to a source cited by this reader.
    i = 0
    while i < len(text):
        if not text[i].isdecimal():
            i += 1
            continue
        end = i + 1
        while end < len(text) and text[end].isdecimal():
            end += 1
        # Bind the immediate unit marker too. A count and a currency
        # amount with the same digits cannot vouch for one another.
        mark = end + int(end < len(text) and text[end].isalpha())
        if not any(
            x.message_span[0] <= i < mark <= x.message_span[1]
            and text[i:end] in claims._numbers(x.citation)
            and text[i:mark] in x.citation
            for x in evidence.values()
        ):
            raise ValueError("UNBOUND_NUMERAL")
        i = end
    return evidence


def _disjoint(text, row):
    # Select an existing contiguous part of the given context. Do not
    # synthesize new words, combine unrelated clauses or infer a role.
    _, asset, person, context, value, private = row
    start, stop = semantic._span(text, context)
    spans = [(start, stop)]
    for q in (person, private):
        if not q:
            continue
        a, b = semantic._span(text, q)
        if start <= a < b <= stop:
            spans = [
                piece
                for lo, hi in spans
                for piece in ((lo, min(hi, a)), (max(lo, b), hi))
                if piece[0] < piece[1]
            ]
    options = [text[a:b].strip() for a, b in spans]
    usable = [v for v in options if sum(c.isalpha() for c in v) >= 2 and text.count(v) == 1]
    if not usable:
        raise ValueError("NO_SEPARATE_CONTEXT")
    return ["S", asset, person, max(usable, key=len), value, private]


def _protected_record(text, base, sources, a, b):
    if any(not all(isinstance(q, str) for q in vote) for vote in (a, b)):
        return dict(base, issues=["INVALID_REVIEW"], hold_reason="UNVERIFIED_EVIDENCE")
    first = claims.individual(text, base, sources, a, b, strict=False)
    if first["grade"] or a[:3] != b[:3] or len(a) != 6 or len(b) != 6 or a[5] != b[5]:
        return first
    try:
        rows = [_disjoint(text, v) for v in (a, b)]
        retry = claims.individual(text, base, sources, *rows, strict=False)
        if retry["grade"] == "S":
            retry["hits"][0]["original_contexts"] = [a[3], b[3]]
            return retry
    except (TypeError, ValueError, AttributeError):
        pass
    return first


def attach_owner(session, text, row):
    if row["stage"] != "INDIVIDUAL" or row["grade"] != "S":
        return
    base = row["individual"]
    pending = [h for h in base["hits"] if h.get("kind") == "rule" and not h.get("person")]
    if not pending:
        return
    try:
        a, b = (read((text,)).review.answer for read in session.channels)
        if a[0] == b[0] == "S":
            verified = _protected_record(
                text, dict(base, hits=[], grade=None), session._sources, a, b
            )
            for proof in verified["hits"]:
                if not proof.get("person") or not proof.get("confirmed") or proof["grade"] != "S":
                    continue
                matches = [
                    h
                    for h in pending
                    if h["asset"] == proof["asset"] and h["span"] == proof["span"]
                ]
                if len(matches) == 1:
                    matches[0].update(
                        person=proof["person"], identity=proof["identity"], attribution=proof
                    )
    except (KeyError, IndexError, TypeError, AttributeError, ValueError):
        pass  # Never weaken an existing rule decision when attribution fails.
    return


@dataclass(frozen=True)
class Unit:
    kind: str
    source: str
    text: str
    quote: str
    span: tuple[int, int]


def _partition(text, answer):
    if not isinstance(answer, list) or not 2 <= len(answer) <= 9 or answer[0] != "O":
        raise ValueError("INVALID_PARTITION")
    units = []
    for part in answer[1:]:
        if not isinstance(part, list) or len(part) != 4 or not all(type(v) is str for v in part):
            raise ValueError("INVALID_CLAUSE")
        source, phrase, quote, kind = part
        if kind not in ("FULL", "PART", "EDIT") or not any(c.isalpha() for c in phrase):
            raise ValueError("UNSUPPORTED_CLAUSE")
        if kind == "EDIT":
            if source or quote or any(not (c.isalpha() or c == " " or c in ".?!") for c in phrase):
                raise ValueError("INVALID_INSTRUCTION")
        elif not source or not quote:
            raise ValueError("MISSING_SOURCE")
        units.append(Unit(kind, source, phrase, quote, semantic._span(text, phrase)))
    units.sort(key=lambda u: u.span)
    pos = 0
    for unit in units:
        i, j = unit.span
        if i < pos or text[pos:i].strip():
            raise ValueError("INCOMPLETE_COVERAGE")
        pos = j
    if text[pos:].strip() or not any(u.source for u in units):
        raise ValueError("NO_COMPLETE_PUBLIC_PROOF")
    if sum(u.kind == "EDIT" for u in units) > 1 or any(u.kind == "EDIT" for u in units[1:-1]):
        raise ValueError("MISPLACED_INSTRUCTION")
    return units


def _witness(unit, doc):
    local = _support(unit.text, {unit.source: doc}, ["O", [unit.source, unit.text, unit.quote]])[
        unit.source
    ]
    have = claims._numbers(unit.text)
    source = claims._numbers(doc.text)
    if not have <= source:
        raise ValueError("UNSUPPORTED_NUMBER")
    if have != source:
        # Strict projection: omit the complete numeric field. Never select
        # just one operand, endpoint or amount from a numeric statement.
        if unit.kind != "PART" or have or len(source) != 1 or sum(source.values()) != 1:
            raise ValueError("PARTIAL_NUMBER")
        if claims._numbers(unit.quote) != source:
            raise ValueError("UNCITED_OMISSION")
    return dict(vars(local), message_span=unit.span, relation=unit.kind)


def _compatible(text, left, right):
    """Independent partitions may split an attached token at an edit boundary.

    No data can be skipped: each side has already covered the whole input.
    Neither boundaries between two facts nor independent words can shift.
    """
    if len(left) != len(right):
        return False
    if all(x.span == y.span and x.source == y.source for x, y in zip(left, right, strict=True)):
        return True
    if len(left) != 2 or [u.kind for u in left] != [u.kind for u in right]:
        return False
    if sorted(u.kind for u in left) != ["EDIT", "FULL"]:
        return False
    x, y = (next(u for u in units if u.kind == "FULL") for units in (left, right))
    if x.source != y.source or x.quote != y.quote:
        return False
    if x.span[0] == y.span[0]:
        lo, hi = sorted((x.span[1], y.span[1]))
        attached = lo > 0 and not text[lo - 1].isspace()
    elif x.span[1] == y.span[1]:
        lo, hi = sorted((x.span[0], y.span[0]))
        attached = hi < len(text) and not text[hi].isspace()
    else:
        return False
    if not attached or not text[lo:hi].isalpha():
        return False
    return all(
        any(c.isalpha() for c in text[max(a.span[0], b.span[0]) : min(a.span[1], b.span[1])])
        for a, b in zip(left, right, strict=True)
    )


def verify(text, base, docs, left, right):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        sources = {d.identifier: d for d in docs}
        a, b = (_partition(text, r) for r in (left, right))
        if not _compatible(text, a, b):
            raise ValueError("CLAUSE_DISAGREEMENT")
        proofs = []
        seen = set()
        partition = []
        for x, y in zip(a, b, strict=True):
            # Agreement on public entailment suffices for a public projection.
            # Only agreement in both directions can certify a complete fact.
            relation = x.kind if x.kind == y.kind else "PART"
            if x.span != y.span and x.kind != "EDIT":
                relation = "PART"  # not an exact shared binding for C
            partition.append((relation, x.source, x.span))
            if x.kind == "EDIT":
                continue
            if x.source in seen or x.source not in sources:
                raise ValueError("INVALID_AUTHORITY")
            seen.add(x.source)
            doc = sources[x.source]
            witnesses = [_witness(z, doc) for z in (x, y)]
            if semantic._apart(witnesses[0]["source_span"], witnesses[1]["source_span"]):
                raise ValueError("DISJOINT_WITNESSES")
            frame = grounding.Frame(
                mode="asserted", people=[], membership="none", amount_basis="none"
            )
            proof = grounding.assess(text, base, doc, [], frame, "PAIRED_CLAUSES", witnesses)
            if proof["grade"] != "O" or proof["assessment"]["review_required"]:
                raise ValueError("UNVERIFIED_POLICY")
            proofs.append(proof)
        out = proofs[0].copy()
        out.update(
            hits=[hit for p in proofs for hit in p["hits"]],
            assessments=[p["assessment"] for p in proofs],
            partition=partition,
            second_partition=[(u.kind, u.source, u.span) for u in b],
            evidence_digest=digest(
                [text, left, right, [sources[k].revision for k in sorted(seen)]]
            ),
        )
        return out
    except (TypeError, ValueError, IndexError, KeyError, AttributeError) as exc:
        issue = str(exc)
        return dict(
            base,
            issues=[issue if issue.isupper() else "INVALID_PARTITION"],
            hold_reason="UNVERIFIED_EVIDENCE",
        )


@dataclass(frozen=True)
class Eligibility:
    role: str
    qualification: str
    link: int
    quote: str


def verify_attribution(lines, signal, checks):
    if len(checks) != 2:
        raise ValueError("MISSING_QUALIFICATION")
    desired = "STUDENT" if signal["asset"] == "SCH-10" else "IN"
    anchors = []
    for check in checks:
        if check.role != "SAME":
            raise ValueError("EVENT_NOT_PROVEN")
        if check.qualification != desired:
            raise ValueError("STATUS_NOT_PROVEN")
        n = check.link
        if type(n) is not int or n not in signal["refs"] or n < 1 or n > len(lines):
            raise ValueError("LINK_NOT_CITED")
        if n in {r[0] for r in signal["person_spans"]}:
            raise ValueError("CIRCULAR_IDENTITY")
        results = {r[0] for r in signal["locations"]}
        if (n in results) != (desired == "STUDENT"):
            raise ValueError("WRONG_LINK")
        anchors.append((n, *semantic._span(lines[n - 1], check.quote)))
    a, b = anchors
    if a[0] != b[0] or semantic._apart(a[1:], b[1:]):
        raise ValueError("LINK_DISAGREEMENT")
    return dict(qualification=desired, anchors=anchors)


def check_projection(text, checks):
    if len(checks) != 2:
        raise ValueError("MISSING_SCOPE_AUDIT")
    for decision, quote in checks:
        semantic._span(text, quote)
        if decision not in ("SAME", "OMISSION"):
            raise ValueError("UNVERIFIED_DERIVATION")


@dataclass(frozen=True)
class Appointment:
    source: str
    revision: str
    masked: str


@dataclass(frozen=True)
class Attribution:
    asset: str
    appointment: str
    link: int
    outcome: int
    qualification: str
    event: str
    cohort: str
    universal: bool
    member: bool
    prefix: str
    student: str = ""
    joint_title: str = ""


@dataclass(frozen=True)
class Observation:
    review: claims.Review
    indirect: Attribution | None = None


def directory(sources, entries):
    """Host attests currency, exclusivity and scope before the session starts."""
    records = {}
    seen = set()
    for entry in entries:
        (doc,) = [
            x
            for x in sources
            if x.identifier == entry.source
            and x.revision == entry.revision
            and x.provenance == "host"
        ]
        before, after = entry.masked.split("□")
        if (
            not before.strip()
            or not after.strip()
            or not doc.text.startswith(before)
            or not doc.text.endswith(after)
            or entry.source in records
            or entry.masked in seen
        ):
            raise ValueError("AMBIGUOUS_APPOINTMENT")
        hidden = doc.text[len(before) : -len(after)]
        if not hidden.strip() or hidden != hidden.strip():
            raise ValueError("INVALID_REDACTION")
        semantic._span(doc.text, hidden)
        seen.add(entry.masked)
        records[entry.source] = entry
    return records


def _anchors(lines, docs, entry, check):
    if (
        check.prefix != digest(lines)
        or check.member is not True
        or check.universal is not True
        or type(check.link) is not int
        or type(check.outcome) is not int
        or not 1 <= check.link <= len(lines)
        or not 1 <= check.outcome <= len(lines)
        or check.link == check.outcome
        or len(lines) not in (check.link, check.outcome)
    ):
        raise ValueError("UNBOUND_RISK")
    role = docs[check.link - 1]
    outcome = docs[check.outcome - 1]
    if not role or not outcome or role.provenance != "host" or outcome.provenance != "host":
        raise ValueError("MISSING_PUBLIC_SOURCE")
    if len({role.identifier, outcome.identifier, entry.source}) != 3:
        raise ValueError("REUSED_SOURCE")
    if not all(
        len(x.strip()) >= 2 and any(ch.isalpha() for ch in x)
        for x in (check.event, check.cohort, check.qualification)
    ):
        raise ValueError("EMPTY_ANCHOR")
    anchors = (
        semantic._span(lines[check.link - 1], check.qualification),
        semantic._span(entry.masked, check.event),
        semantic._span(role.text, check.event),
        semantic._span(role.text, check.cohort),
        semantic._span(outcome.text, check.cohort),
    )
    if not semantic._apart(anchors[2], anchors[3]):
        raise ValueError("CIRCULAR_ROLE")
    if check.student:
        anchors += (
            semantic._span(role.text, check.student),
            semantic._span(outcome.text, check.student),
        )
        if semantic._apart(anchors[3], anchors[5]) or semantic._apart(anchors[4], anchors[6]):
            if not check.joint_title:
                raise ValueError("DISJOINT_STUDENT")
            # Disjoint group/status tokens must belong to the same certified
            # phrase in both source documents. Mere proximity is insufficient.
            for text, group, status in (
                (role.text, anchors[3], anchors[5]),
                (outcome.text, anchors[4], anchors[6]),
            ):
                a, b = semantic._span(text, check.joint_title)
                if (a, b) != (min(group[0], status[0]), max(group[1], status[1])) or any(
                    ch in check.joint_title for ch in ".?!。！？;\n,"
                ):
                    raise ValueError("UNBOUND_STUDENT_TITLE")
                anchors += ((a, b),)
    return anchors


def resolve_indirect(lines, docs, records, left, right, *, access=None):
    if len(lines) != len(docs) or left is None or right is None:
        raise ValueError("MISSING_PROOF")
    if (left.asset, left.appointment, left.link, left.outcome) != (
        right.asset,
        right.appointment,
        right.link,
        right.outcome,
    ):
        raise ValueError("INDIRECT_DISAGREEMENT")
    entry = records[left.appointment]
    first, second = (_anchors(lines, docs, entry, c) for c in (left, right))
    if any(semantic._apart(a, b) for a, b in zip(first, second, strict=True)):
        raise ValueError("DISJOINT_ANCHORS")
    cat, _ = semantic.policies()
    item = cat.asset(left.asset)
    if (
        not item
        or item.baseline_grade.value != "S"
        or left.asset == "SCH-10"
        or "person_linked" not in item.required_facts
    ):
        raise ValueError("UNSUPPORTED_INDIRECT_ASSET")
    facts = set(cat.asset_common_facts) | {"person_linked"}
    if "student_context_verified" in item.required_facts:
        if not left.student or not right.student:
            raise ValueError("MISSING_STUDENT")
        facts.add("student_context_verified")
    if access and left.asset == "IT-04":
        sources = (lines[left.outcome - 1], docs[left.outcome - 1].text)
        for line, quote in zip(sources, access, strict=True):
            semantic._span(line, quote)
        facts.add("security_detail_verified")
    grade = assess_verified_asset(cat, left.asset, frozenset(facts), profile="baseline")
    if not grade.recommended_grade or grade.recommended_grade.value != "S":
        raise ValueError("INSUFFICIENT_EVIDENCE")
    value = lines[left.outcome - 1]
    return dict(
        grade="S",
        **({"access_detail": list(access)} if access else {}),
        asset=left.asset,
        name=item.name_ko,
        person=None,
        person_spans=[],
        basis="INDIRECT_PUBLIC_ROLE",
        appointment=entry.source,
        revision=entry.revision,
        role=entry.masked,
        refs=sorted([left.link, left.outcome]),
        anchors=[first, second],
        checked=sorted(facts),
        candidate=item.team_draft_grade.value,
        locations=[(left.outcome, 0, len(value))],
        citation=value,
        value=value,
        review_required=True,
    )


def review_claims(session, lines, docs, fields, generate):
    try:
        a, b = (r(tuple(lines)) for r in session.channels)
        hits, issues = claims.resolve(lines, a.review, b.review, strict=False)
        verified = []
        for signal in hits:
            proof = verify_attribution(lines, signal, session.attribution(tuple(lines), signal))
            verified.append(dict(signal, eligibility=proof))
        if not hits and (a.indirect is not None or b.indirect is not None):
            if issues not in ([], ["UNCERTAIN"], ["READER_DISAGREEMENT"]):
                raise ValueError("INVALID_BASE_REVIEW")
            verified = [session.resolve_role(lines, docs, a, b)]
            issues = []
        return verified, issues, session._reviewed | {digest(lines)}
    except (KeyError, ValueError, IndexError, AttributeError, TypeError) as exc:
        msg = str(exc)
        return (
            [],
            [msg if isinstance(exc, ValueError) and msg.isupper() else "MISSING_INDIRECT_EVIDENCE"],
            session._reviewed,
        )


def resolve_role(session, lines, docs, a, b):
    return resolve_indirect(lines, docs, session.records, a.indirect, b.indirect)
