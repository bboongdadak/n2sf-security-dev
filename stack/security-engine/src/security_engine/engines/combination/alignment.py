"""Source-bound ordinary notices and subset claims for sequential admission.

A citation may justify publishing that *some* people had a result. That is
never a universal witness for assigning the result to an individual."""

from . import disclosure, population, readings, semantic, source_proof
from .source_proof import require


def register(value):
    """Finite endings only. Preserve quoted reports, negation, tense and argument order."""
    value = " ".join(value.split())
    require(value, "EMPTY_CLAUSE")
    for suffix, plain in (
        ("하였습니다", "했다"),
        ("하였다", "했다"),
        ("했습니다", "했다"),
        ("되었습니다", "됐다"),
        ("되었다", "됐다"),
        ("됐습니다", "됐다"),
        ("돼요", "된다"),
        ("합니다", "한다"),
        ("됩니다", "된다"),
        ("입니다", "이다"),
        ("있습니다", "있다"),
        ("없습니다", "없다"),
        ("있어요", "있다"),
        ("없어요", "없다"),
        ("않습니다", "않는다"),
        ("었습니다", "었다"),
        ("았습니다", "았다"),
        ("했어요", "했다"),
        ("었어요", "었다"),
        ("았어요", "았다"),
    ):
        if value.endswith(suffix):
            return value[: -len(suffix)] + plain
    return value


def clauses(text):
    """Split only unambiguous sentence boundaries. Never drop a trailing clause."""
    raw = text.strip().removesuffix(".")
    require(raw and not any(x in raw for x in "\n\r;!?。！？"), "CLAUSE_BOUNDARY")
    pieces = raw.split(". ")
    require(len(pieces) <= 4 and all("." not in x for x in pieces), "CLAUSE_BOUNDARY")
    return tuple(register(x) for x in pieces)


def topic(first):
    words = first.split()
    topics = [
        (i, t[:-1]) for i, t in enumerate(words[:-1]) if t.endswith(("은", "는")) and len(t) >= 3
    ]
    require(
        len(topics) == 1 and not any(x.endswith(("와", "과", "및")) for x in words[:-1]),
        "AMBIGUOUS_TOPIC",
    )
    index, noun = topics[0]
    require(first.count(noun) == 1, "AMBIGUOUS_TOPIC")
    return words[: index + 1]


def shared(first, second):
    subject = topic(first)
    demonstrative, sep, rest = second.partition(" ")
    require(sep and demonstrative in {"이", "그", "해당"}, "REFERENCE_CHANGED")
    # Accept only a complete repeated suffix of the *unique* topical noun
    # phrase. Neither the demonstrative nor the number of spaces fixes its width.
    words = rest.split()
    spans = [n for n in range(1, len(subject) + 1) if words[:n] == subject[-n:] and len(words) > n]
    require(len(spans) == 1, "REFERENCE_CHANGED")
    width = spans[0]
    return tuple(words[:width]), " ".join(words[width:])


def notice_clauses(text):
    """Do not turn a rumour, proposal or statement by another office into approval."""
    values = clauses(text)
    lead, sep, rest = values[0].partition("에 따르면 ")
    if sep:
        person, space, document = lead.rpartition(" ")
        require(
            space and person.isalpha() and document in {"공시", "공고", "확정본", "발표"} and rest,
            "UNBOUND_OFFICE",
        )
        return (person, document), (rest, *values[1:])
    return None, values


def same_notice(text, original):
    """Equivalence of the entire notice, including any dependent second predicate."""
    origin, source = notice_clauses(original)
    attribution, current = notice_clauses(text)
    require(not attribution or origin == attribution, "UNSUPPORTED_ISSUER")
    if origin and not attribution:
        require(len(source) == 1 and origin[1] in {"공시", "공고", "확정본"}, "MISSING_ATTRIBUTION")
    if current == source:
        return "ORDERED_CLAUSES"
    require(len(source) == 2, "NOTICE_CONTENT_CHANGED")
    first, second = source
    reference, tail = shared(first, second)
    if len(current) == 2:
        require(first == current[0] and (reference, tail) == shared(*current), "SCOPE_CHANGED")
        return "BOUND_REFERENCE"
    require(len(current) == 1, "CLAUSE_COUNT_CHANGED")
    # Only a stative predicate followed by an overt conjunct is eligible.
    # In particular -거나, -면, -지만 and -다고 are not conjunctions here.
    require(first.endswith(("있다", "없다")), "UNPROVEN_ELLIPSIS")
    require(
        any(
            current[0] == first[:-1] + ending + tail
            for ending in ("으며, ", "고, ", "으며 ", "고 ")
        ),
        "UNPROVEN_ELLIPSIS",
    )
    return "SHARED_TOPIC"


def has_unbound_student(source):
    """A category in an overt restriction is not a personal record.

    Do not drop any restriction. The complete clause is still compared by
    same_notice. Unknown uses still need the population or role proof.
    """
    tokens = source.split()
    for i, word in enumerate(tokens):
        if "학생" not in word:
            continue
        if word.endswith("학생에") and tokens[i + 1 : i + 2] in (["한해"], ["한하여"]):
            continue
        return True
    return False


def partial_claim(text, group, quantifier, outcome):
    raw = source_proof.terminal(text)
    a, b = disclosure._quote(raw, group)
    x, y = semantic._span(raw, quantifier)
    c, d = disclosure._quote(raw, outcome)
    require(b <= x < y <= c < d == len(raw), "PARTIAL_SPAN")
    gap = raw[b:c].strip()
    require(
        gap in {"중 일부만", "중 일부가", "중 일부", "중 절반만", "중 일부는"}
        and any(ch.isalpha() for ch in quantifier),
        "PARTIAL_SCOPE",
    )
    return source_proof.organization(raw[:a].strip()), gap, register(outcome)


def partial(text, doc, pair, extractors):
    proof = []
    for r in pair:
        current, g, q, v = r.population
        original, asset, h, x, y = r.comparison.distribution
        require(
            current == original == "PART" and g == h == r.comparison.publication.cohort,
            "CHANGED_POPULATION",
        )
        a = partial_claim(text, g, q, v)
        b = partial_claim(doc.text, h, x, y)
        require(a[1:] == b[1:] and (not a[0] or a[0] == b[0]), "CHANGED_PARTIAL_RESULT")
        proof.append((asset, g, a, b))
    require(proof[0] == proof[1], "PARTIAL_DISAGREEMENT")
    population.verify(text, doc, pair, extractors)
    return dict(kind="SUBSET", group=proof[0][1], asset=proof[0][0], scope=proof[0][2][1])


def permit(text, doc, pair, reported):
    require(
        doc.provenance == "host" and doc.revision and doc.identifier not in reported,
        "INVALID_NOTICE",
    )
    token = disclosure.bind(text, doc)
    for r in pair:
        c = r.comparison
        p = c.publication
        require(
            c.reading.binding == token
            and c.reading.source == doc.identifier
            and p.citation == doc.text,
            "NOTICE_BINDING",
        )
        require(
            p.mode == c.mode == "F" and r.scope == "FACT" and not p.event and not c.role,
            "UNSUPPORTED_STATUS",
        )
        require(
            c.reading.relation in {"SAME", "LESS"}
            and r.difference in {"KEEP", "TONE", "OMIT"}
            and c.reading.reason.strip(),
            "OUTSIDE_PUBLIC_SCOPE",
        )
    return token


class AdministrativeGrammar:
    """Require an actual appointment. A candidate, helper or delegate is not an incumbent."""

    @staticmethod
    def occupant(noun):
        args = noun.split()
        if len(args) < 3 or args[-1] not in {"분", "사람", "이", "자"}:
            return False
        if args[0] not in {"업무를", "역할을", "일을", "직무를", "을", "를"}:
            return False
        return tuple(args[1:-1]) in {("담당하는",), ("맡은",), ("맡고", "있는"), ("전담하는",)}

    @staticmethod
    def alternation(value):
        words = register(value).split()
        # A completed receipt and an actual refund have the same direction
        # only for an explicitly monetary object, with the same qualifiers.
        if len(words) >= 2 and words[-1] in {"돌려받았다", "환불받았다"}:
            obj, case = source_proof.suffix(words[-2], ("을", "를"))
            if case and obj in {
                "등록금",
                "수업료",
                "입학금",
                "전형료",
                "수강료",
                "보증금",
                "납입금",
                "이용료",
                "학비",
                "회비",
                "식비",
                "기숙사비",
            }:
                return ("refund", tuple(words[:-2]), obj)
        return source_proof.alternation(value)


def verify_notice(session, text, base, pair):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        a, b = pair
        require(
            a is not b
            and a.comparison is not b.comparison
            and a.comparison.reading is not b.comparison.reading,
            "REUSED_CHANNEL",
        )
        if any(
            r.comparison.publication.event or (r.population and r.population[0] == "ALL")
            for r in pair
        ):
            for r in pair:
                if r.comparison.publication.event:
                    # Distinguish reporting a roster from explicitly certifying it.
                    (source,) = [
                        d.text
                        for d in session._sources
                        if d.identifier == r.comparison.reading.source
                    ]
                    if "에서 확인한 " in text and "에서 확인한 " not in source:
                        require(
                            any(
                                x in source
                                for x in ("확정 명부", "확정 공고", "확인했다", "확인해 알렸다")
                            ),
                            "UNPROVEN_VERIFIER",
                        )
            return source_proof.verify_source(session, text, base, pair)
        (doc,) = [d for d in session._sources if d.identifier == a.comparison.reading.source]
        binding = permit(text, doc, pair, session.reported)
        if any(
            r.population or r.comparison.distribution or r.comparison.publication.cohort
            for r in pair
        ):
            proof = partial(text, doc, pair, session.extractors)
        else:
            require(
                doc.asset
                in {
                    "LIFE-03",
                    "ACA-04",
                    "ADM-03",
                    "HR-03",
                    "SCH-23",
                    "SCH-24",
                    "SCH-25",
                    "SCH-26",
                },
                "UNSUPPORTED_NOTICE",
            )
            require(
                not any(r.comparison.publication.student for r in pair)
                and not any(
                    book.masked.split("□")[0] in doc.text for book in session.records.values()
                ),
                "MISSING_SUBJECT",
            )
            # A missing extraction must not route a known appointment or cohort
            # through the ordinary-notice channel, avoiding membership checks.
            require(
                not session.hierarchy.locate(doc.text) and not has_unbound_student(doc.text),
                "UNVERIFIED_POPULATION",
            )
            proof = dict(kind="NOTICE", alignment=same_notice(text, doc.text))
        # FULL follows exhaustive comparison, never a reviewer-supplied grade.
        votes = [
            [
                "O",
                [r.comparison.reading.source, text, r.comparison.publication.citation, "FULL"],
            ]
            for r in pair
        ]
        result = readings.verify(text, base, session._sources, *votes)
        if result["grade"] == "O":
            proof.update(binding=binding, revision=doc.revision)
            result["disclosure"] = dict(source=doc.identifier, binding=binding, source_proof=proof)
            session._verified[binding] = proof
        return result
    except (KeyError, IndexError, TypeError, ValueError, AttributeError) as exc:
        reason = str(exc)
        return dict(
            base,
            issues=[
                reason
                if isinstance(exc, ValueError) and reason.isupper()
                else "UNVERIFIED_ALIGNMENT"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )


def review_history(session, lines, docs, fields, generate):
    proofs = [
        session._verified.get(disclosure.bind(t, d), {}) if d else {}
        for t, d in zip(lines, docs, strict=True)
    ]
    # A subset does not identify the one role holder even if both models say it does.
    if any(
        p.get("kind") == "ROLE" and q.get("kind") == "SUBSET" and p["group"] == q["group"]
        for p in proofs
        for q in proofs
    ):
        return [], ["PARTIAL_MEMBERSHIP_UNKNOWN"], session._reviewed
    return population.review_population(session, lines, docs, fields, generate)


def mark_collective(session, text, base):
    # Unknown groups are still raw candidates. Do not decide by a name ending.
    a, b = [f(text) for f in session.comparisons]
    require(a is not b and a.population == b.population, "DIFFERENT_SUBJECT")
    force, group, extent, value = a.population
    require(force == "ALL", "UNSUPPORTED_SCOPE")
    (doc,) = [
        d
        for d in session._sources
        if d.identifier == a.comparison.reading.source == b.comparison.reading.source
    ]
    for r in (a, b):
        require(
            r.comparison.reading.binding == disclosure.bind(text, doc)
            and r.comparison.publication.cohort == group
            and group in doc.text,
            "NO_GROUP_ANCHOR",
        )
    support = [d.identifier for d in session._sources if d.provenance == "host" and group in d.text]
    require(len(set(support)) >= 2, "SINGLE_ANCHOR")
    parsed = source_proof.aggregate(text, group, extent, value)
    (lo, hi), _, (end, _) = parsed.boundaries
    matches = list(source_proof.STUDENT.finditer(text))
    require(
        matches and all(lo <= m.start() < hi and m.end() <= end for m in matches),
        "UNRELATED_PERSON",
    )
    require(all(h["span"][0] >= end for h in base["hits"]), "OVERLAP")
    base.update(
        policy_hits=base["hits"],
        hits=[],
        identity_basis="GROUP",
        identity_spans=[(lo, hi)],
        identity_evidence=dict(
            group=group,
            quantifier=extent,
            person_linked=False,
            spans=[m.span() for m in matches],
            support=support,
        ),
        policy_block_retained=True,
        semantic_grade=None,
    )


def annotate_collective(session, text, row):
    b = row["individual"]
    if b.get("grade") == "S" and b.get("hits") and all(h.get("kind") == "rule" for h in b["hits"]):
        try:
            mark_collective(session, text, b)
        except (KeyError, IndexError, ValueError, AttributeError, TypeError):
            pass  # no secondary diagnosis can downgrade the policy
