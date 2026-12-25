"""Verify anonymized counts, population constraints and approved group releases."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from itertools import groupby
from types import MappingProxyType

from . import alignment, disclosure, events, policy, scholarship, semantic
from .codec import digest
from .records import inside
from .source_proof import require


@dataclass(frozen=True)
class Population:
    ledger: str
    revision: str
    members: frozenset[str]


@dataclass(frozen=True)
class Register:
    rows: Mapping[str, Population]

    @classmethod
    def load(cls, data, pin, sources):
        require(digest(data) == pin, "STALE_REGISTER")
        docs = {s.identifier: s for s in sources}
        result = {}
        for ref, row in data.items():
            doc = docs.get(ref)
            require(
                doc
                and doc.asset == "SCH-28"
                and doc.provenance == "host"
                and row["revision"] == digest(doc.text),
                "UNBOUND_COUNT",
            )
            members = row["members"]
            require(
                isinstance(members, list)
                and members
                and all(isinstance(x, str) and x.strip() for x in members)
                and len(set(members)) == len(members),
                "INVALID_POPULATION",
            )
            require(isinstance(row["ledger"], str) and row["ledger"].strip(), "UNBOUND_SNAPSHOT")
            result[ref] = Population(row["ledger"], row["revision"], frozenset(members))
        return cls(MappingProxyType(result))


def measure(text, population, readings):
    require(population.revision == digest(text), "STALE_COUNT")
    a, b = readings
    require(
        a is not b and all(isinstance(r, (list, tuple)) and len(r) == 3 for r in readings),
        "MISSING_COUNT",
    )
    # Only one integer in the whole release. Dates, ranges, denominators,
    # fractions and multi-column numbers need their own verified binding.
    numbers = ["".join(g) for numeric, g in groupby(text, str.isnumeric) if numeric]
    require(numbers == [a[0]] == [b[0]] and a[0].isascii() and a[0].isdecimal(), "COUNT_MISMATCH")
    require(a[2] == b[2] and a[2] in {"APPLIED", "SELECTED", "PAID"}, "OUTCOME_MISMATCH")
    start, end = zip(*(semantic._span(text, r[1]) for r in readings), strict=True)
    require(any(ch.isalpha() for ch in text[max(start) : min(end)]), "OUTCOME_SCOPE")
    count = int(a[0])
    require(0 < count < len(population.members), "COUNT_RANGE")
    return count, a[2]


def difference(left, right):
    (a, (n, x)), (b, (m, y)) = left, right
    require(a.ledger == b.ledger and x == y, "INCOMPARABLE_COUNTS")
    if a.members < b.members:
        return difference(right, left)
    require(b.members < a.members, "NOT_NESTED")
    members = a.members - b.members
    change = n - m
    require(0 <= change <= len(members), "IMPOSSIBLE_DELTA")
    require(change == len(members), "UNRESOLVED_SUBSET")
    return members, x


def full_notice(text, doc):
    return (
        doc
        and doc.asset in {"SCH-24", "SCH-25", "SCH-26", "SCH-30"}
        and doc.provenance == "host"
        and doc.membership == "none"
        and not doc.join_profile
        and not doc.columns
        and len(doc.parts) == 1
        and doc.parts[0].role == "notice"
        and doc.parts[0].quote == doc.text
        and text == doc.text
    )


def verify_count_notice(session, text, base, pair):
    old = events.verify_event(session, text, base, pair)
    if (
        old.get("grade")
        or base["hits"]
        or not text.endswith("!")
        or base.get("hold_reason") == "ANONYMITY_REVIEW"
    ):
        return old
    # One declarative sentence only, identical including all internal
    # punctuation and spacing. Never normalize a question or an excerpt.
    try:
        a, b = pair
        (doc,) = [
            d
            for d in session._sources
            if d.identifier == a.comparison.reading.source == b.comparison.reading.source
        ]
        require(
            a is not b
            and full_notice(doc.text, doc)
            and doc.text.endswith(".")
            and text[:-1] == doc.text[:-1]
            and text[:-1].strip()
            and text[-2].isalpha()
            and not any(c in text[:-1] for c in ".!?。！？\n\r"),
            "NOT_WHOLE",
        )
        require(
            all(
                r.scope == "FACT"
                and r.difference == "KEEP"
                and r.comparison.mode == "F"
                and r.comparison.reading.binding == disclosure.bind(text, doc)
                and r.comparison.reading.relation == "SAME"
                and r.comparison.reading.reason.strip()
                and not r.comparison.reading.attribution
                and r.comparison.publication.citation == doc.text
                for r in pair
            ),
            "NO_PUBLIC_CONSENSUS",
        )
        registry = session._authority.registry
        require(
            not registry
            or not any(doc.identifier == part[0] for m in registry.records for part in m.links),
            "DESIGNATED_SOURCE",
        )
        official = session._authority.individual(doc.text, release=session._release)
        require(
            official["grade"] == "O" and [h["asset"] for h in official["hits"]] == [doc.asset],
            "NO_APPROVAL",
        )
        cat = session._release.pair[0]
        facts = frozenset([*cat.asset_common_facts, *cat.public_required_facts])
        check = semantic.assess_verified_asset(cat, doc.asset, facts, profile="baseline")
        require(
            check.recommended_grade
            and check.recommended_grade.value == "O"
            and not check.review_required,
            "REVIEW_NEEDED",
        )
        hit = dict(
            official["hits"][0],
            kind="grounded",
            fields=[],
            quote=text,
            span=(0, len(text)),
            source=doc.identifier,
            revision=doc.revision,
            provenance=doc.provenance,
            reason="SOURCE_FACTS",
            proof="FULL_TERMINAL",
            checked=sorted(facts),
        )
        return semantic._describe(
            dict(
                policy.report([hit]),
                classifier=base["classifier"],
                assessment=check.model_dump(mode="json"),
                public_basis="SOURCE_FACTS",
            )
        )
    except (TypeError, AttributeError, KeyError, IndexError, ValueError):
        return old


def review_counts(session, lines, docs, fields, generate):
    if session.register is None or not any(
        d and d.identifier in session.register.rows for d in docs
    ):
        return scholarship.review_history(session, lines, docs, fields, generate)
    try:
        require(len(lines) == len(docs) == 2 and all(docs), "COUNT_HISTORY_SCOPE")
        rows = []
        other = []
        for text, doc in zip(lines, docs, strict=True):
            population = session.register.rows.get(doc.identifier)
            if population is None:
                require(full_notice(text, doc), "UNPROVEN_SEPARATION")
                other.append(doc)
                continue
            require(text == doc.text and session._stats.get(doc.identifier) == doc, "STALE_COUNT")
            measures = tuple(read(text) for read, _ in session.count_readers)
            rows.append((population, measure(text, population, measures)))
        votes = tuple(v(tuple(lines)) for _, v in session.count_readers)
        if other:
            require(votes == ("O", "O") and not fields, "UNRESOLVED_NOTICE")
            # Retain normal review for unrelated complete procedural notices.
            return alignment.review_history(session, lines, docs, fields, generate)
        students, outcome = difference(*rows)
        require(votes == ("S", "S"), "COUNT_DISAGREEMENT")
        facts = frozenset(
            {
                "asset_type_verified",
                "source_evidence_verified",
                "content_present",
                "person_linked",
                "student_context_verified",
            }
        )
        check = semantic.assess_verified_asset(
            session._release.pair[0], "SCH-19", facts, profile="baseline"
        )
        require(check.recommended_grade and check.recommended_grade.value == "S", "POLICY_REJECTED")
        hit = dict(
            asset="SCH-19",
            grade="S",
            reason="NESTED_COUNTS",
            checked=sorted(facts),
            refs=[1, 2],
            outcome=outcome,
            subjects=sorted(students),
            counts=[v[0] for _, v in rows],
        )
        return [hit], [], session._reviewed | {digest(lines)}
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        return [], [str(exc) if str(exc).isupper() else "COUNT_UNVERIFIED"], session._reviewed


@dataclass(frozen=True)
class Constraint:
    members: frozenset[str]
    lower: int
    upper: int


@dataclass(frozen=True)
class Consequence:
    positive: frozenset[str]
    negative: frozenset[str]
    shared: bool


def infer(rules, *, budget=50000):
    """Intersect all feasible assignments. A search cutoff never certifies a fact.

    Members with identical incidence columns are interchangeable. Assign only
    their total in each cell. A cell fixes each individual iff every feasible
    total is its full size, or every feasible total is zero.
    """
    require(0 < len(rules) <= 16 and sum(len(r.members) for r in rules) <= 100000, "SCOPE_LIMIT")
    columns = defaultdict(list)
    for i, r in enumerate(rules):
        require(
            isinstance(r.members, frozenset)
            and type(r.lower) is type(r.upper) is int
            and 0 <= r.lower <= r.upper <= len(r.members)
            and r.members,
            "INVALID_BOUNDS",
        )
        for person in r.members:
            columns[person].append(i)
    cells = defaultdict(set)
    for person, indices in columns.items():
        cells[tuple(indices)].add(person)
    require(len(cells) <= 96, "CELL_LIMIT")
    order = sorted(cells, key=lambda k: (-len(k), len(cells[k]), k))
    rest = [tuple(len(r.members) for r in rules)]
    for col in order:
        rest.append(tuple(n - (len(cells[col]) if i in col else 0) for i, n in enumerate(rest[-1])))

    @lru_cache(maxsize=8192)
    def visit(j, lo, hi):
        nonlocal budget
        if j == len(order):
            return (0, 0) if not any(lo) else None
        col = order[j]
        size = len(cells[col])
        start = max(0, max(lo[i] - rest[j + 1][i] for i in col))
        end = min(size, min(hi[i] for i in col))
        common = None
        for count in range(start, end + 1):
            budget -= 1
            require(budget >= 0, "SEARCH_LIMIT")
            lows = list(lo)
            highs = list(hi)
            for i in col:
                lows[i] = max(0, lo[i] - count)
                highs[i] = min(rest[j + 1][i], hi[i] - count)
            result = visit(j + 1, tuple(lows), tuple(highs))
            if result is None:
                continue
            pos, neg = result
            if count == size:
                pos |= 1 << j
            if count == 0:
                neg |= 1 << j
            common = (pos, neg) if common is None else (common[0] & pos, common[1] & neg)
            if common == (0, 0):
                break
        return common

    result = visit(0, tuple(r.lower for r in rules), tuple(r.upper for r in rules))
    require(result is not None, "CONTRADICTORY_EVIDENCE")

    def expand(bits):
        return frozenset(
            person for j, col in enumerate(order) if bits & (1 << j) for person in cells[col]
        )

    return Consequence(expand(result[0]), expand(result[1]), any(len(k) > 1 for k in order))


def same_declaration(text, source):
    """Only repetitions of an existing ASCII separator and declarative endings."""

    def words(s):
        if len(s) < 2 or s[-1] not in ".!" or not s[-2].isalpha() or s != s.strip():
            return ()
        if any(not (c.isalpha() or c == " ") for c in s[:-1]):
            return ()
        return tuple(t for t in s[:-1].split(" ") if t)

    return bool(words(source)) and words(source) == words(text)


def verify_ledger_notice(session, text, base, pair):
    prior = verify_count_notice(session, text, base, pair)
    if prior.get("grade") or base.get("hits") or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return prior
    try:
        a, b = pair
        (doc,) = [
            d
            for d in session._sources
            if d.identifier == a.comparison.reading.source == b.comparison.reading.source
        ]
        require(full_notice(doc.text, doc) and same_declaration(text, doc.text), "TEXT_CHANGED")
        require(
            a is not b and any(p.comparison.reading.relation == "SAME" for p in pair),
            "NO_SUPPORT",
        )
        for p in pair:
            r = p.comparison.reading
            require(
                r.binding == disclosure.bind(text, doc)
                and r.relation in {"SAME", "CHANGE"}
                and not r.attribution
                and not r.quotes
                and r.reason.strip()
                and p.comparison.publication.citation == doc.text
                and p.scope == "FACT"
                and p.comparison.mode == "F"
                and not p.comparison.distribution,
                "INVALID_CITATION",
            )
        official = session._authority.individual(doc.text, release=session._release)
        require(
            official["grade"] == "O" and [h["asset"] for h in official["hits"]] == [doc.asset],
            "NO_APPROVAL",
        )
        cat = session._release.pair[0]
        facts = frozenset(
            {
                "asset_type_verified",
                "source_evidence_verified",
                "content_present",
                "analysis_complete",
                "official_public_authority_verified",
                "full_content_verified",
                "no_protected_content",
            }
        )
        check = semantic.assess_verified_asset(cat, doc.asset, facts, profile="baseline")
        require(
            check.recommended_grade
            and check.recommended_grade.value == "O"
            and not check.review_required,
            "CRITERIA_UNMET",
        )
        # Keep both message and publication bytes for the existing C registry.
        proof = [
            dict(
                source=doc.identifier,
                phrase=text,
                citation=doc.text,
                relation="FULL",
                message_span=(0, len(text)),
                source_span=(0, len(doc.text)),
                reading=p.comparison.reading.relation,
            )
            for p in pair
        ]
        hit = dict(
            official["hits"][0],
            kind="grounded",
            fields=[],
            quote=text,
            span=(0, len(text)),
            source=doc.identifier,
            revision=doc.revision,
            provenance=doc.provenance,
            reason="SOURCE_FACTS",
            proof="PAIRED_NOTICES",
            witnesses=proof,
            checked=sorted(facts),
        )
        return semantic._describe(
            dict(
                policy.report([hit]),
                classifier=base["classifier"],
                assessment=check.model_dump(mode="json"),
                public_basis="SOURCE_FACTS",
            )
        )
    except (TypeError, AttributeError, KeyError, IndexError, ValueError):
        return prior


def review_constraints(session, lines, docs, fields, generate):
    if not session.register or not all(d and d.identifier in session.register.rows for d in docs):
        return review_counts(session, lines, docs, fields, generate)
    try:
        scope = set()
        rules = []
        for text, doc in zip(lines, docs, strict=True):
            require(
                text == doc.text and session._stats.get(doc.identifier) == doc, "UNBOUND_SOURCE"
            )
            row = session.register.rows[doc.identifier]
            values = tuple(reader(text) for reader, _ in session.count_readers)
            number, event = measure(text, row, values)
            scope.add((row.ledger, event))
            rules.append(Constraint(row.members, number, number))
        require(len(scope) == 1, "INCOMPARABLE_EVENTS")
        consequence = infer(rules)
        votes = tuple(judge(tuple(lines)) for _, judge in session.count_readers)
        if not consequence.shared:
            require(votes == ("O", "O") and not fields, "UNVERIFIED_SEPARATION")
            return [], [], session._reviewed | {digest(lines)}
        require(consequence.positive, "NO_UNIQUE_POSITIVE")
        require(votes == ("S", "S"), "DISAGREEMENT")
        facts = frozenset(
            {
                "asset_type_verified",
                "source_evidence_verified",
                "content_present",
                "person_linked",
                "student_context_verified",
            }
        )
        verdict = semantic.assess_verified_asset(
            session._release.pair[0], "SCH-19", facts, profile="baseline"
        )
        require(
            verdict.recommended_grade and verdict.recommended_grade.value == "S",
            "POLICY_UNVERIFIED",
        )
        signal = dict(
            asset="SCH-19",
            grade="S",
            reason="NECESSARY_OUTCOME",
            checked=sorted(facts),
            refs=list(range(1, len(lines) + 1)),
            outcome=event,
            subjects=sorted(consequence.positive),
            counts=[rule.lower for rule in rules],
        )
        return [signal], [], session._reviewed | {digest(lines)}
    except (TypeError, AttributeError, KeyError, IndexError, ValueError) as exc:
        return [], [str(exc) if str(exc).isupper() else "UNVERIFIED_EVIDENCE"], session._reviewed


def horizontal_only(text, source):
    """A separator can change width, never disappear, move or split a token."""

    def tokens(t):
        return tuple(
            " " if space else "".join(chars)
            for space, chars in groupby(t, lambda ch: ch in " \t\u00a0\u3000")
        )

    return bool(
        text
        and text != source
        and text == text.strip()
        and source == source.strip()
        and len(text.splitlines()) == len(source.splitlines()) == 1
        and tokens(text) == tokens(source)
    )


def numeric_fields(text):
    start = 0
    for number, items in groupby(text, str.isnumeric):
        token = "".join(items)
        end = start + len(token)
        if number:
            yield token, (start, end)
        start = end


def constrained_count(text, row, readings, partitions):
    """Validate both count roles without selecting the first or smaller number."""
    require(row.revision == digest(text), "STALE_COUNT")
    nums = list(numeric_fields(text))
    if len(nums) == 1:
        return measure(text, row, readings)
    require(
        len(nums) == 2 and all(t.isascii() and t.isdecimal() and str(int(t)) == t for t, _ in nums),
        "COUNT_FORMAT",
    )
    refs = dict(nums)
    require(
        len(refs) == 2 and all(text[end:].startswith("명") for _, (_, end) in nums),
        "NOT_PERSON_COUNTS",
    )
    a, b = readings
    left, right = partitions
    require(
        a is not b
        and left is not right
        and all(
            isinstance(r, (tuple, list))
            and len(r) == n
            and all(isinstance(t, str) and t.strip() for t in r)
            for r, n in ((a, 3), (b, 3), (left, 4), (right, 4))
        ),
        "MISSING_ROLES",
    )
    require(a[2] == b[2] and a[2] in {"PAID", "SELECTED", "APPLIED"}, "EVENT_MISMATCH")
    total = str(len(row.members))
    require(
        left[0] == right[0] == total
        and left[2] == right[2] == a[0] == b[0]
        and {total, a[0]} == set(refs)
        and 0 < int(a[0]) < len(row.members),
        "ROSTER_MISMATCH",
    )

    def cited(quote, t):
        start, end = semantic._span(text, quote)
        u, v = refs[t]
        require(start <= u < v < end, "UNBOUND_COUNT_ROLE")
        return start, end

    predicates = []
    for reading, roles in zip(readings, partitions, strict=True):
        population = cited(roles[1], total)
        result = cited(roles[3], reading[0])
        require(
            not inside(refs[reading[0]], population) and population != result,
            "AMBIGUOUS_POPULATION",
        )
        pred = cited(reading[1], reading[0])
        predicates.append(pred)
    lo = max(p[0] for p in predicates)
    hi = min(p[1] for p in predicates)
    require(
        any(
            text[i].isalpha() and not any(u <= i <= v for u, v in refs.values())
            for i in range(lo, hi)
        ),
        "NO_EVENT_EVIDENCE",
    )
    return int(a[0]), a[2]


def verify_public(session, text, base, pair):
    prior = verify_ledger_notice(session, text, base, pair)
    if prior.get("grade") or base.get("hits") or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return prior
    try:
        a, b = pair
        (doc,) = [
            d
            for d in session._sources
            if d.identifier == a.comparison.reading.source == b.comparison.reading.source
        ]
        require(full_notice(doc.text, doc) and horizontal_only(text, doc.text), "TEXT_CHANGED")
        require(
            a is not b
            and a.comparison.reading is not b.comparison.reading
            and all(
                p.difference == "KEEP" and p.comparison.reading.relation == "SAME" for p in pair
            ),
            "NO_SUPPORT",
        )
        for p in pair:
            r = p.comparison.reading
            require(
                r.binding == disclosure.bind(text, doc)
                and r.relation == "SAME"
                and not r.attribution
                and not r.quotes
                and r.reason.strip()
                and p.comparison.publication.citation == doc.text
                and p.scope == "FACT"
                and p.comparison.mode == "F"
                and not p.comparison.distribution,
                "INVALID_CITATION",
            )
        official = session._authority.individual(doc.text, release=session._release)
        require(
            official["grade"] == "O" and [h["asset"] for h in official["hits"]] == [doc.asset],
            "NO_APPROVAL",
        )
        cat = session._release.pair[0]
        facts = frozenset(
            {
                "asset_type_verified",
                "source_evidence_verified",
                "content_present",
                "analysis_complete",
                "official_public_authority_verified",
                "full_content_verified",
                "no_protected_content",
            }
        )
        check = semantic.assess_verified_asset(cat, doc.asset, facts, profile="baseline")
        require(
            check.recommended_grade
            and check.recommended_grade.value == "O"
            and not check.review_required,
            "CRITERIA_UNMET",
        )
        # Keep both message and publication bytes for the existing C registry.
        proof = [
            dict(
                source=doc.identifier,
                phrase=text,
                citation=doc.text,
                relation="FULL",
                message_span=(0, len(text)),
                source_span=(0, len(doc.text)),
                reading=p.comparison.reading.relation,
            )
            for p in pair
        ]
        hit = dict(
            official["hits"][0],
            kind="grounded",
            fields=[],
            quote=text,
            span=(0, len(text)),
            source=doc.identifier,
            revision=doc.revision,
            provenance=doc.provenance,
            reason="SOURCE_FACTS",
            proof="PAIRED_NOTICES",
            witnesses=proof,
            checked=sorted(facts),
        )
        return semantic._describe(
            dict(
                policy.report([hit]),
                classifier=base["classifier"],
                assessment=check.model_dump(mode="json"),
                public_basis="SOURCE_FACTS",
            )
        )
    except (TypeError, AttributeError, KeyError, IndexError, ValueError):
        return prior


def review_history(session, lines, docs, fields, generate):
    if (
        not getattr(session, "denominators", ())
        or not any(len(list(numeric_fields(t))) > 1 for t in lines)
        or not session.register
        or not all(docs)
        or not any(d.identifier in session.register.rows for d in docs)
    ):
        return review_constraints(session, lines, docs, fields, generate)
    try:
        scope = set()
        rules = []
        for text, doc in zip(lines, docs, strict=True):
            if doc.identifier not in session.register.rows:
                require(len(lines) == 2 and full_notice(text, doc), "UNPROVEN_SEPARATION")
                continue
            require(
                text == doc.text and session._stats.get(doc.identifier) == doc, "UNBOUND_SOURCE"
            )
            row = session.register.rows[doc.identifier]
            values = tuple(reader(text) for reader, _ in session.count_readers)
            parts = tuple(fetch(text) for fetch in session.denominators)
            number, event = constrained_count(text, row, values, parts)
            scope.add((row.ledger, event))
            rules.append(Constraint(row.members, number, number))
        require(len(scope) == 1, "INCOMPARABLE_EVENTS")
        consequence = infer(rules)
        votes = tuple(judge(tuple(lines)) for _, judge in session.count_readers)
        if len(rules) != len(lines):
            require(votes == ("O", "O") and not fields, "UNRESOLVED_NOTICE")
            return alignment.review_history(session, lines, docs, fields, generate)
        if not consequence.shared:
            require(votes == ("O", "O") and not fields, "UNVERIFIED_SEPARATION")
            return [], [], session._reviewed | {digest(lines)}
        require(consequence.positive, "NO_UNIQUE_POSITIVE")
        require(votes == ("S", "S"), "DISAGREEMENT")
        facts = frozenset(
            {
                "asset_type_verified",
                "source_evidence_verified",
                "content_present",
                "person_linked",
                "student_context_verified",
            }
        )
        verdict = semantic.assess_verified_asset(
            session._release.pair[0], "SCH-19", facts, profile="baseline"
        )
        require(
            verdict.recommended_grade and verdict.recommended_grade.value == "S",
            "POLICY_UNVERIFIED",
        )
        signal = dict(
            asset="SCH-19",
            grade="S",
            reason="NECESSARY_OUTCOME",
            checked=sorted(facts),
            refs=list(range(1, len(lines) + 1)),
            outcome=event,
            subjects=sorted(consequence.positive),
            counts=[rule.lower for rule in rules],
        )
        return [signal], [], session._reviewed | {digest(lines)}
    except (TypeError, AttributeError, KeyError, IndexError, ValueError) as exc:
        return [], [str(exc) if str(exc).isupper() else "UNVERIFIED_EVIDENCE"], session._reviewed
