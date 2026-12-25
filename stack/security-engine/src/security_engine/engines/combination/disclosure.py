"""Compare scope, issuer, outcome and temporal meaning of two readings."""

from dataclasses import dataclass

from . import claims, readings, semantic
from .codec import digest
from .readings import verify as verify_clauses


@dataclass(frozen=True)
class Permission:
    """Narrow, host-controlled scope for one approved role description."""

    source: str
    revision: str
    role: str
    qualification: str


@dataclass(frozen=True)
class Reading:
    """The two source comparisons are independent of any local permission."""

    binding: str
    source: str
    relation: str
    reason: str
    quotes: tuple[str, ...] = ()
    attribution: str = ""


def bind(text, doc):
    return digest(["disclosure-v1", text, doc.identifier, doc.revision, doc.text])


def _pair(text, role, status, *, embedded=False):
    if not all(
        isinstance(v, str) and len(v.strip()) >= 2 and any(c.isalpha() for c in v)
        for v in (role, status)
    ):
        raise ValueError("EMPTY_SCOPE")
    a, b = semantic._span(text, role), semantic._span(text, status)
    if not semantic._apart(a, b):
        # A role can be discontinuous around its subject. Only accept the
        # same full-clause citation from both readers, with text on both sides.
        if not (
            embedded
            and a[0] < b[0] < b[1] < a[1]
            and text.strip().rstrip(".?!") == role
            and all(
                sum(c.isalpha() for c in part) >= 2
                for part in (text[a[0] : b[0]], text[b[1] : a[1]])
            )
        ):
            raise ValueError("ROLE_STATUS_OVERLAP")
    return a, b


def _bare(text, doc, readings, permissions):
    matches = [p for p in permissions if p.source == doc.identifier and p.revision == doc.revision]
    if len(matches) != 1:
        raise ValueError("ATTRIBUTION_REQUIRED")
    allow = matches[0]
    if doc.provenance != "host" or not doc.revision or doc.asset != "LIFE-03":
        raise ValueError("UNSUPPORTED_SCOPE")
    if claims._numbers(text) != claims._numbers(doc.text):
        raise ValueError("CHANGED_QUANTITY")
    # A permission for one record never covers an extra sentence.
    if any(c in text.strip().rstrip(".?!") for c in ".?!。！？;；\n\r"):
        raise ValueError("MULTIPLE_CLAIMS")
    expected = _pair(doc.text, allow.role, allow.qualification)
    proofs = []
    for reading in readings:
        role, status, published_role, published_status = reading.quotes
        current = _pair(text, role, status, embedded=readings[0].quotes == readings[1].quotes)
        public = _pair(doc.text, published_role, published_status)
        if expected != public:
            raise ValueError("WRONG_APPROVED_SCOPE")
        proofs.append(current + public)
    if any(semantic._apart(a, b) for a, b in zip(*proofs, strict=True)):
        raise ValueError("SCOPE_DISAGREEMENT")
    return proofs


def assess(text, base, docs, readings, permissions=(), *, profiles=None):
    """No permission is implied by the readers, an asset ID or a public label."""
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        readings = tuple(readings)
        a, b = readings
        if a is b or any(not isinstance(x, Reading) for x in readings):
            raise ValueError("INVALID_CHANNEL")
        if a.source != b.source:
            raise ValueError("DIFFERENT_SOURCE")
        (doc,) = [d for d in docs if d.identifier == a.source]
        token = bind(text, doc)
        if any(x.binding != token or not x.reason.strip() for x in readings):
            raise ValueError("UNBOUND_READING")
        relations = {a.relation, b.relation}
        if relations & {"CHANGE", "ADDED", "UNKNOWN"}:
            raise ValueError("OUTSIDE_PUBLIC_SCOPE")
        proof = None
        citations = None
        # Only the host knows which releases are descriptions. Missing
        # configuration defaults to requiring attribution for LIFE-03.
        reported = doc.asset == "LIFE-03" if profiles is None else doc.identifier in profiles
        if any(g.source == doc.identifier for g in permissions):
            reported = True
        if relations == {"BARE"}:
            if not reported or a.attribution or b.attribution:
                raise ValueError("ATTRIBUTION_CONFLICT")
            proof = _bare(text, doc, readings, permissions)
            relation = "PART"
        elif relations <= {"SAME", "LESS"} and not any(x.quotes for x in readings):
            if reported:
                if not all(
                    len(r.attribution.strip()) >= 2 and any(c.isalpha() for c in r.attribution)
                    for r in readings
                ):
                    raise ValueError("MISSING_ATTRIBUTION")
                citations = [semantic._span(text, r.attribution) for r in readings]
                if semantic._apart(*citations):
                    raise ValueError("DISJOINT_ATTRIBUTION")
            relation = "FULL" if relations == {"SAME"} else "PART"
        else:
            raise ValueError("INCOMPATIBLE_CLAIMS")
        votes = [["O", [x.source, text, doc.text, relation]] for x in readings]
        result = verify_clauses(text, base, docs, *votes)
        if result["grade"] == "O":
            result = dict(
                result,
                disclosure=dict(
                    source=doc.identifier,
                    revision=doc.revision,
                    binding=token,
                    basis="AUTHORIZED_OMISSION" if proof else "PUBLISHED_CONTENT",
                    status_authenticated=False,
                    anchors=proof,
                    attribution=citations,
                    relations=[a.relation, b.relation],
                    reasons=[a.reason, b.reason],
                ),
            )
        return result
    except (ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
        reason = str(exc)
        return dict(
            base,
            issues=[
                reason
                if isinstance(exc, ValueError) and reason.isupper()
                else "MISSING_DISCLOSURE_PROOF"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )


@dataclass(frozen=True)
class Assertion:
    mode: str
    citation: str
    event: str
    cohort: str
    student: str = ""


@dataclass(frozen=True)
class Comparison:
    reading: Reading
    publication: Assertion
    mode: str
    role: tuple[str, ...] = ()
    distribution: tuple[str, ...] = ()
    continuation: tuple[str, ...] = ()


def _quote(text, value):
    if not isinstance(value, str) or sum(ch.isalpha() for ch in value) < 2:
        raise ValueError("WEAK_CITATION")
    return semantic._span(text, value)


def _source(doc, fact):
    if fact.mode not in {"F", "R", "U"} or not doc.revision or doc.provenance != "host":
        raise ValueError("UNVERIFIED_SOURCE")
    spans = [_quote(doc.text, fact.citation), _quote(doc.text, fact.cohort)]
    if fact.event:
        event = _quote(doc.text, fact.event)
        if not semantic._apart(spans[1], event):
            raise ValueError("CIRCULAR_ROLE")
        spans.append(event)
    elif doc.asset == "LIFE-03":
        raise ValueError("MISSING_ROLE")
    if fact.student:
        _quote(fact.cohort, fact.student)
    return spans


def _aligned(a, b):
    return len(a) == len(b) and all(not semantic._apart(i, j) for i, j in zip(a, b, strict=True))


def continuation(text, doc, proofs):
    # Only a second scope clause. Preserve the entire original message.
    evidence = []
    for first, second, relation, citation in proofs:
        if relation != "SCOPE":
            raise ValueError("ADDITIONAL_CLAIM")
        a, b = _quote(text, first), _quote(text, second)
        if (
            a[0] != 0
            or text[a[1] : b[0]].strip() not in (".", "。")
            or text[b[1] :].strip() not in ("", ".", "。")
            or any(c in first + second for c in ".?!。！？;；\n\r")
        ):
            raise ValueError("UNCOVERED_CLAUSE")
        evidence.append((a, b, _quote(doc.text, citation)))
    if len(evidence) != 2 or not _aligned(*evidence):
        raise ValueError("CLAUSE_DISAGREEMENT")
    return evidence


def universal(doc, claims):
    evidence = []
    assets = set()
    for status, asset, cohort, extent, value in claims:
        if status != "ALL" or not asset:
            raise ValueError("NOT_UNIVERSAL")
        assets.add(asset)
        evidence.append(tuple(_quote(doc.text, q) for q in (cohort, extent, value)))
    if len(assets) != 1 or len(evidence) != 2 or not _aligned(*evidence):
        raise ValueError("DISTRIBUTION_DISAGREEMENT")
    return assets.pop(), evidence


def _check(text, doc, a, b):
    if a is b or a.reading is b.reading:
        raise ValueError("INVALID_CHANNEL")
    left, right = a.publication, b.publication
    if left.mode != right.mode or a.mode != b.mode:
        raise ValueError("MODALITY_DISAGREEMENT")
    if left.mode != a.mode:
        raise ValueError("CHANGED_COMMITMENT")
    if not _aligned(_source(doc, left), _source(doc, right)):
        raise ValueError("SOURCE_DISAGREEMENT")
    if {a.reading.relation, b.reading.relation} - {"SAME", "LESS"}:
        raise ValueError("NOT_ENTAILED")
    if any(c in text.strip().rstrip(".?!。！？") for c in ".?!。！？;；\n\r"):
        if left.event or left.mode != "F" or not all(x.continuation for x in (a, b)):
            raise ValueError("MULTIPLE_CLAIMS")
        continuation(text, doc, [x.continuation for x in (a, b)])
    for item in (a, b):
        if item.reading.attribution:
            _quote(text, item.reading.attribution)
    if left.mode == "F" and left.event:
        if any(len(x.role) != 2 for x in (a, b)):
            raise ValueError("MISSING_ROLE_EVIDENCE")
        spans = [[_quote(text, q) for q in x.role] for x in (a, b)]
        if not _aligned(*spans) or any(not (i[0] < j[0] or i[1] > j[1]) for i, j in spans):
            raise ValueError("ROLE_DISAGREEMENT")
        return spans
    return []


def evaluate(text, base, docs, pair, *, reported=()):
    """A host's known reported-only designation always takes priority."""
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        a, b = pair
        if not all(isinstance(x, Comparison) for x in (a, b)):
            raise ValueError("INVALID_COMPARISON")
        (doc,) = [s for s in docs if s.identifier == a.reading.source == b.reading.source]
        if doc.identifier in reported and a.publication.mode != "R":
            raise ValueError("REPORT_ONLY")
        spans = _check(text, doc, a, b)
        attributed = a.mode != "F"
        answer = assess(
            text,
            base,
            docs,
            (a.reading, b.reading),
            profiles=(doc.identifier,) if attributed else (),
        )
        if answer["grade"] == "O":
            answer["disclosure"].update(
                mode=a.mode,
                source_quotes=[x.publication.citation for x in (a, b)],
                role_spans=spans,
                basis="PRESERVED_QUALIFIER" if attributed else "DIRECTLY_ASSERTED",
            )
        return answer
    except (TypeError, AttributeError, ValueError, IndexError, KeyError) as exc:
        issue = str(exc)
        return dict(
            base,
            issues=[
                issue if isinstance(exc, ValueError) and issue.isupper() else "INVALID_COMPARISON"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )


def verify_reading(session, text, base, pair):
    result = evaluate(text, base, session._sources, pair, reported=session.reported)
    if result["grade"] == "O":
        session._evidence[result["disclosure"]["binding"]] = pair
    return result


def review_roles(session, lines, docs, fields, generate):
    signals, issues, reviewed = readings.review_claims(session, lines, docs, fields, generate)
    valid = []
    for signal in signals:
        if signal.get("basis") in {"INDIRECT_PUBLIC_ROLE", "PUBLIC_UNIVERSAL_ROLE"} and not all(
            docs[i - 1]
            and (pair := session._evidence.get(bind(lines[i - 1], docs[i - 1])))
            and all(x.mode == "F" for x in pair)
            for i in signal["refs"]
        ):
            issues = [*issues, "UNPROVEN_MEMBERSHIP"]
        else:
            valid.append(signal)
    return valid, issues, reviewed


def resolve_role(session, lines, docs, a, b):
    if a.indirect and b.indirect:
        signal = readings.resolve_role(session, lines, docs, a, b)
        i, j = a.indirect.link - 1, a.indirect.outcome - 1
        role = session._evidence[bind(lines[i], docs[i])]
        result = session._evidence[bind(lines[j], docs[j])]
        # Two positive combination votes cannot overrule a limited,
        # missing or mismatched source population.
        asset, spans = universal(docs[j], [x.distribution for x in result])
        for x, y, channel in zip(role, result, (a, b), strict=True):
            if (
                asset != signal["asset"]
                or not x.role
                or y.publication.event
                or x.publication.event != channel.indirect.event
                or x.publication.cohort != y.publication.cohort
                or y.distribution[2] != channel.indirect.cohort
                or y.distribution[2] != y.publication.cohort
                or x.publication.student != y.publication.student
            ):
                raise ValueError("UNSUPPORTED_GROUP_LINK")
        return dict(signal, distribution=spans)
    # Neither an O vote nor an unrelated ambiguity authorizes this path.
    proposal = a.indirect or b.indirect
    other = b if a.indirect else a
    if (
        not proposal
        or other.review.answer[0] != "H"
        or len(lines) != 2
        or {proposal.link, proposal.outcome} != {1, 2}
    ):
        raise ValueError("MISSING_PROOF")
    # A separate proof using the full public outcome and the uniquely
    # appointed role. Do not treat the uncertain reader as a positive vote.
    i, j = proposal.link - 1, proposal.outcome - 1
    role = session._evidence[bind(lines[i], docs[i])]
    result = session._evidence[bind(lines[j], docs[j])]
    if (
        any(x.mode != "F" for x in (*role, *result))
        or any(x.publication.event or not x.distribution for x in result)
        or not complete_result(session, role, result)
    ):
        raise ValueError("INCOMPLETE_PUBLIC_FACT")
    asset, spans = universal(docs[j], [x.distribution for x in result])
    if asset != proposal.asset:
        raise ValueError("WRONG_ASSET")
    proofs = []
    for x, y in zip(role, result, strict=True):
        src = x.publication
        if (
            not x.role
            or not src.event
            or src.cohort != y.publication.cohort
            or src.cohort != y.distribution[2]
            or src.student != y.publication.student
        ):
            raise ValueError("DIFFERENT_POPULATION")
        matches = [k for k, v in session.records.items() if src.event in v.masked]
        if matches != [proposal.appointment]:
            raise ValueError("AMBIGUOUS_OWNER")
        proofs.append(
            readings.Attribution(
                asset,
                matches[0],
                i + 1,
                j + 1,
                x.role[1],
                src.event,
                src.cohort,
                True,
                True,
                digest(lines),
                src.student,
            )
        )
    readings._anchors(lines, docs, session.records[proposal.appointment], proposal)
    signal = readings.resolve_indirect(lines, docs, session.records, *proofs)
    return dict(signal, distribution=spans, basis="PUBLIC_UNIVERSAL_ROLE", pair_disputed=True)


def same_result(session, role, result):
    return all(x.reading.relation == "SAME" for x in result)


@dataclass(frozen=True)
class Interpretation:
    comparison: Comparison
    scope: str
    difference: str
    population: tuple[str, ...] = ()
    count: tuple[str, ...] = ()
    logic: tuple[str, ...] = ()
    issuer: tuple[str, ...] = ()


@dataclass(frozen=True)
class _CheckedComparison(Comparison):
    """Private result of reconciliation. Never accept proof flags from an input."""

    verified_issuer: bool = False
    headcount_only: bool = False


COMMITMENT = {"FACT": "F", "REPORT": "R", "OPEN": "U"}
PRESERVING = frozenset({"KEEP", "TONE", "OMIT"})


def _headcount(text, source, readers):
    """Do not turn a change to a rate, amount, threshold or period into an omission."""
    have, original = claims._numbers(text), claims._numbers(source)
    if have == original:
        return None
    if have or sum(original.values()) != 1:
        raise ValueError("CHANGED_NUMBER")
    spans = []
    for r in readers:
        kind, quote, cohort = r.count
        if (
            kind != "TOTAL"
            or r.comparison.reading.relation != "LESS"
            or cohort != r.comparison.publication.cohort
            or claims._numbers(quote) != original
        ):
            raise ValueError("NOT_A_HEADCOUNT")
        group = _quote(source, cohort)
        amount = semantic._span(source, quote)
        if not semantic._apart(group, amount) or not any(c.isalpha() for c in quote):
            raise ValueError("UNBOUND_NUMBER")
        spans.append((group, amount))
    if not _aligned(*spans):
        raise ValueError("HEADCOUNT_DISAGREEMENT")
    return spans


def _universal_form(text, fields):
    """ALL P and NONE (not P) have the same polarity over a fixed cohort."""
    quantity, polarity, predicate, operator = fields
    if quantity not in {"ALL", "NONE"} or polarity not in {"POS", "NEG"}:
        raise ValueError("NOT_A_UNIVERSAL")
    pred = _quote(text, predicate)
    quant = semantic._span(text, operator)
    if not semantic._apart(pred, quant) or not any(c.isalpha() for c in operator):
        raise ValueError("UNBOUND_QUANTIFIER")
    return (quantity == "ALL") == (polarity == "POS"), pred, quant


def polarity_check(text, source, records):
    """Local scope check only. No independent release or classification."""
    evidence = []
    for row in records:
        if len(row) != 9 or row[-1] != "SAME":
            raise ValueError("UNSCOPED_NEGATION")
        current = _universal_form(text, row[:4])
        published = _universal_form(source, row[4:8])
        if current[0] != published[0]:
            raise ValueError("NEGATION_REVERSED")
        evidence.append((current, published))
    if len(evidence) != 2:
        raise ValueError("NO_SECOND_SCOPE")
    for left, right in zip(*evidence, strict=True):
        if left[0] != right[0] or not _aligned(left[1:], right[1:]):
            raise ValueError("INCONSISTENT_NEGATION")
    return evidence


def _population(text, doc, readers):
    """Verify the cited extent on both sides before reusing a universal fact."""
    claims = [r.comparison.distribution for r in readers]
    asset, _ = universal(doc, claims)
    spans = []
    for r in readers:
        quantifier, who, extent, result = r.population
        if quantifier != "ALL" or r.comparison.distribution[2] != r.comparison.publication.cohort:
            raise ValueError("POPULATION_CHANGED")
        group = _quote(text, who)
        predicate = _quote(text, result)
        bound = semantic._span(text, extent)
        if not any(c.isalpha() for c in extent):
            raise ValueError("INCOMPLETE_POPULATION")
        spans.append((group, bound, predicate))
    if not _aligned(*spans):
        raise ValueError("POPULATION_DISAGREEMENT")
    # A predicate may surround its subject. If the quantifier covers
    # the predicate too, require separate, independently located proof.
    lower = max(x[2][0] for x in spans)
    upper = min(x[2][1] for x in spans)
    independent = sum(
        text[i].isalpha() and all(not (lo <= i < hi) for x in spans for lo, hi in x[:2])
        for i in range(lower, upper)
    )
    logic = None
    if any(r.logic for r in readers) or independent < 2:
        logic = polarity_check(text, doc.text, [r.logic for r in readers])
        for (current, published), (group, bound, predicate), r in zip(
            logic, spans, readers, strict=True
        ):
            if (
                not semantic._apart(group, current[1])
                or semantic._apart(bound, current[2])
                or semantic._apart(predicate, current[1])
                or semantic._apart(
                    published[1], semantic._span(doc.text, r.comparison.distribution[4])
                )
                or semantic._apart(
                    published[2], semantic._span(doc.text, r.comparison.distribution[3])
                )
            ):
                raise ValueError("UNBOUND_NEGATION")
    return dict(
        asset=asset, spans=spans, polarity=logic, headcount=_headcount(text, doc.text, readers)
    )


def same_issuer(text, source, proofs):
    """Validate explicit attribution separately from the embedded fact."""
    anchors = []
    for decision, who, action, authority, published in proofs:
        if decision != "MATCH" or who != authority:
            raise ValueError("ISSUER_NOT_PROVEN")
        spans = (
            _quote(text, who),
            _quote(text, action),
            _quote(source, authority),
            _quote(source, published),
        )
        if not semantic._apart(*spans[:2]) or not semantic._apart(*spans[2:]):
            raise ValueError("CIRCULAR_ISSUER")
        anchors.append(spans)
    if len(anchors) != 2 or not _aligned(*anchors):
        raise ValueError("ISSUER_DISAGREEMENT")
    return anchors


def reconcile(text, docs, readers):
    a, b = readers
    if a is b or not all(isinstance(r, Interpretation) for r in readers):
        raise ValueError("INVALID_INTERPRETATION")
    x, y = a.comparison, b.comparison
    if x is y or x.reading is y.reading:
        raise ValueError("REUSED_PROOF")
    (doc,) = [d for d in docs if d.identifier == x.reading.source == y.reading.source]
    if any(m.reading.binding != bind(text, doc) for m in (x, y)):
        raise ValueError("UNBOUND_READING")
    attribution = None
    if a.scope == b.scope and a.scope in COMMITMENT:
        target = COMMITMENT[a.scope]
    elif (
        {a.scope, b.scope} == {"FACT", "REPORT"}
        and all(
            c.mode == "R"
            and c.publication.mode == "F"
            and c.publication.event
            and c.reading.relation == "LESS"
            for c in (x, y)
        )
        and all(r.difference == "OMIT" and r.issuer for r in readers)
    ):
        # Both layers (a fact and its announcement) are in the same
        # approved release. An unverified report alone never qualifies.
        attribution = same_issuer(text, doc.text, [r.issuer for r in readers])
        for r, spans in zip(readers, attribution, strict=True):
            cue = _quote(text, r.comparison.reading.attribution)
            if semantic._apart(cue, spans[1]):
                raise ValueError("UNBOUND_ISSUER")
        target = "F"
    else:
        raise ValueError("SCOPE_DISAGREEMENT")
    if any(c.publication.mode != target for c in (x, y)):
        raise ValueError("CHANGED_COMMITMENT")
    if any(c.reading.relation not in {"SAME", "LESS"} for c in (x, y)):
        raise ValueError("NOT_ENTAILED")
    for r in readers:
        c = r.comparison
        if r.difference not in PRESERVING:
            raise ValueError("MATERIAL_CHANGE")
        if c.mode == target:
            continue
        # A report-like delivery can preserve an already public proposition.
        # Never remove uncertainty or turn a named report into asserted fact.
        projected_role = (
            target == "F"
            and c.publication.event
            and r.difference == "OMIT"
            and all(
                s.comparison.reading.relation == "LESS" and len(s.comparison.role) == 2
                for s in readers
            )
            and any(s.difference == "TONE" for s in readers)
        )
        projected_count = (
            not c.publication.event
            and target == "F"
            and r.difference == "OMIT"
            and c.reading.relation == "LESS"
            and claims._numbers(doc.text)
            and not claims._numbers(text)
        )
        if (
            c.mode != "R"
            or not (r.difference == "TONE" or projected_count or projected_role or attribution)
            or not c.reading.attribution
        ):
            raise ValueError("UNSUPPORTED_STYLE_SHIFT")
        _quote(text, c.reading.attribution)
    if bool(x.publication.event) != bool(y.publication.event):
        raise ValueError("DIFFERENT_SUBJECT")
    proof = {}
    if not x.publication.event and target == "F":
        proof = _population(text, doc, readers)
    population_only = bool(proof.get("headcount")) and all(
        r.difference == "OMIT" and r.comparison.reading.relation == "LESS" for r in readers
    )
    checked = tuple(
        _CheckedComparison(
            c.reading,
            c.publication,
            target,
            c.role,
            c.distribution,
            c.continuation,
            bool(attribution),
            population_only,
        )
        for c in (x, y)
    )
    return checked, dict(
        surface=[x.mode, y.mode],
        scope=[a.scope, b.scope],
        issuer=attribution,
        changes=[a.difference, b.difference],
        cues=[x.reading.attribution, y.reading.attribution],
        population=proof,
    )


def verify_scope(session, text, base, pair):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        normalized, proof = reconcile(text, session._sources, pair)
    except (ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
        reason = str(exc)
        return dict(
            base,
            issues=[
                reason
                if isinstance(exc, ValueError) and reason.isupper()
                else "INCOMPLETE_INTERPRETATION"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )
    result = verify_reading(session, text, base, normalized)
    if result["grade"] == "O":
        result["disclosure"]["extent"] = proof
    return result


def complete_result(session, role, result):
    if same_result(session, role, result):
        return True
    # This fallback can only add a protective signal. Original LESS
    # markings stay intact, including at the ordinary public gate.
    return all(isinstance(x, _CheckedComparison) and x.verified_issuer for x in role) and all(
        isinstance(x, _CheckedComparison) and x.headcount_only for x in result
    )
