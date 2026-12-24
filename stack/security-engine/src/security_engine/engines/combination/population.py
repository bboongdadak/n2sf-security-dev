"""Prove group membership, quantifiers and claimed actions."""

from dataclasses import dataclass, replace

from security_engine.engines.classification.university import UNIVERSITY_RAW_PATTERNS

from . import disclosure, readings, semantic
from .codec import digest


@dataclass(frozen=True)
class Edge:
    child: str
    parent: str
    condition: str
    source: str

    def verify(self, doc):
        if self.source != doc.identifier or doc.provenance != "host" or not doc.revision:
            raise ValueError("SCOPE_SOURCE")
        disclosure._quote(doc.text, self.child)
        parent = disclosure._quote(self.child, self.parent)
        restriction = disclosure._quote(self.child, self.condition)
        if not semantic._apart(parent, restriction):
            raise ValueError("CIRCULAR_SCOPE")


class Hierarchy:
    """Only literal, independently cited one-step edges. No transitive closure."""

    def __init__(self, release, left, right):
        if left is right:
            raise ValueError("REUSED_CHANNEL")
        self.release = release
        docs = {d.identifier: d for d in release.public_sources}

        def checked(items):
            edges = {}
            for edge in items:
                if edge.source not in docs:
                    raise ValueError("NO_APPROVED_SOURCE")
                edge.verify(docs[edge.source])
                if edge.source in edges:
                    raise ValueError("DUPLICATE_SCOPE")
                edges[edge.source] = edge
            return edges

        a, b = checked(left), checked(right)
        self._by_source = {
            key: a.get(key) if a.get(key) == b.get(key) else None for key in a.keys() | b.keys()
        }
        self._edges = frozenset(x for x in self._by_source.values() if x)

    def edge(self, identifier):
        if identifier in self._by_source and self._by_source[identifier] is None:
            raise ValueError("SCOPE_DISAGREEMENT")
        return self._by_source.get(identifier)

    def locate(self, text):
        # A shorter embedded literal alone must not erase its condition.
        present = {group for e in self._edges for group in (e.child, e.parent) if group in text}
        maximal = {s for s in present if not any(s != t and s in t for t in present)}
        if not maximal:
            return None
        if len(maximal) != 1:
            raise ValueError("MULTIPLE_GROUPS")
        group = maximal.pop()
        disclosure._quote(text, group)
        for edge in self._edges:
            if group == edge.parent and edge.condition in text:
                raise ValueError("UNBOUND_RESTRICTION")
        return group

    def validate(self, text, doc, readers):
        edge = self.edge(doc.identifier)
        source = self.locate(doc.text)
        current = self.locate(text)
        if not (edge or source or current):
            return False
        if not current or not source or edge and edge.child != source:
            raise ValueError("UNPROVEN_GROUP")
        projected = False
        for r in readers:
            c = r.comparison
            if c.publication.cohort != source:
                raise ValueError("INCOMPLETE_SOURCE_GROUP")
            if c.publication.event:
                if len(c.role) != 2 or c.role[1] != current:
                    raise ValueError("INCOMPLETE_MEMBERSHIP")
                if current != source:
                    if not (
                        edge
                        and current == edge.parent
                        and c.reading.relation == "LESS"
                        and r.scope == "FACT"
                        and c.publication.mode == "F"
                        and c.role[0] == c.publication.event
                        and r.difference == "OMIT"
                    ):
                        raise ValueError("MEMBERSHIP_NOT_PROVEN")
                    projected = True
            elif not r.population or r.population[1] != current or current != source:
                raise ValueError("OUTCOME_SCOPE_CHANGED")
        return projected


def verify_membership(session, text, base, pair):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        left, right = pair
        if left is right or left.comparison is right.comparison:
            raise ValueError("REUSED_CHANNEL")
        (doc,) = [
            d
            for d in session._sources
            if d.identifier == left.comparison.reading.source == right.comparison.reading.source
        ]
        projected = session.hierarchy.validate(text, doc, pair)
        if projected:
            # Preserve LESS. TONE identifies only the independently verified
            # surface shift. An uncited speaker or a changed scope still fails.
            pair = tuple(
                replace(r, difference="TONE") if r.comparison.mode == "R" else r for r in pair
            )
        answer = disclosure.verify_scope(session, text, base, pair)
        if projected and answer["grade"] == "O":
            answer["disclosure"]["extent"]["changes"] = [left.difference, right.difference]
            answer["disclosure"]["membership_projection"] = [
                doc.identifier,
                left.comparison.role[1],
            ]
        return answer
    except (ValueError, AttributeError, KeyError, IndexError, TypeError) as exc:
        reason = str(exc)
        return dict(
            base,
            issues=[
                reason if isinstance(exc, ValueError) and reason.isupper() else "INVALID_SCOPE"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )


def review_population(session, lines, docs, fields, generate):
    signals, issues, seen = disclosure.review_roles(session, lines, docs, fields, generate)
    try:
        if any(
            issue
            not in {
                "QUOTE",
                "UNCERTAIN",
                "MISSING_PROOF",
                "UNSUPPORTED_GROUP_LINK",
                "DIFFERENT_POPULATION",
                "INCOMPLETE_PUBLIC_FACT",
                "READER_DISAGREEMENT",
            }
            for issue in issues
        ):
            return signals, issues, seen
        proof = session.proof(lines, docs)
        if proof:
            if signals and any(
                (v.get("asset"), v.get("appointment")) != (proof["asset"], proof["appointment"])
                for v in signals
            ):
                raise ValueError("CONFLICTING_GROUP_PROOF")
            proof["checked_against"] = issues
            return [proof], [], session._reviewed | {digest(lines)}
        if signals and len(lines) == 2:
            groups = [session.hierarchy.locate(t) for t in lines]
            if all(groups) and groups[0] != groups[1]:
                raise ValueError("UNSUPPORTED_GROUP_LINK")
        return signals, issues, seen
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        msg = str(exc)
        return (
            [],
            [msg if isinstance(exc, ValueError) and msg.isupper() else "INCOMPLETE_GROUP_PROOF"],
            session._reviewed,
        )


def membership_proof(session, lines, docs):
    if len(lines) != 2 or not all(docs):
        return None
    pairs = [
        session._evidence.get(disclosure.bind(line, doc))
        for line, doc in zip(lines, docs, strict=True)
    ]
    if not all(pairs) or not all(
        isinstance(c, disclosure._CheckedComparison) and c.mode == "F" for p in pairs for c in p
    ):
        return None
    indices = [i for i, p in enumerate(pairs) if all(c.publication.event for c in p)]
    if len(indices) != 1:
        return None
    i = indices[0]
    j = 1 - i
    role, outcome = pairs[i], pairs[j]
    if not all(c.distribution and not c.publication.event for c in outcome):
        return None
    here = session.hierarchy.locate(lines[i])
    there = session.hierarchy.locate(lines[j])
    if not here or not there:
        return None
    owner = session.hierarchy.edge(docs[i].identifier)
    target = session.hierarchy.edge(docs[j].identifier)
    # An exact membership or a proved subset is necessary. Related
    # populations without an implication cannot yield a safe negative.
    if here != there and not (owner and owner.child == here and owner.parent == there):
        if (target and target.parent == here) or (
            target and owner and target.parent == owner.parent
        ):
            raise ValueError("MISSING_SUBGROUP_MEMBERSHIP")
        return None
    asset, spans = disclosure.universal(docs[j], [c.distribution for c in outcome])
    proofs = []
    for link, result in zip(role, outcome, strict=True):
        src = link.publication
        if (
            link.role[1] != here
            or result.distribution[2] != there
            or result.publication.cohort != there
            or src.student != result.publication.student
            or link.role[0] != src.event
        ):
            raise ValueError("INCONSISTENT_COHORT_LINK")
        matches = [k for k, v in session.records.items() if src.event in v.masked]
        if len(matches) != 1:
            raise ValueError("AMBIGUOUS_OWNER")
        proofs.append(
            readings.Attribution(
                asset,
                matches[0],
                i + 1,
                j + 1,
                here,
                src.event,
                there,
                True,
                True,
                digest(lines),
                src.student,
            )
        )
    hit = readings.resolve_indirect(lines, docs, session.records, *proofs)
    return dict(hit, distribution=spans, groups=[here, there], basis="VERIFIED_GROUP_LINK")


def annotate_membership(session, text, row):
    # The upstream policy owns raw S/C. A possible group/name collision
    # is useful to the reviewer but cannot create permission to deliver.
    base = row["individual"]
    if base["grade"] == "S" and any(h.get("kind") == "rule" for h in base["hits"]):
        try:
            group = session.hierarchy.locate(text)
            if group:
                start, end = semantic._span(text, group)
                spans = {tuple(h["span"]) for h in base["hits"] if "span" in h}
                if any(
                    start < m.start() < end and m.span("value") in spans
                    for pattern in UNIVERSITY_RAW_PATTERNS.values()
                    if "value" in pattern.groupindex
                    for m in pattern.finditer(text)
                ):
                    row["issues"] = [*row["issues"], "RULE_GROUP_NAME_CONFLICT"]
        except ValueError:
            pass


@dataclass(frozen=True)
class Predicate:
    quote: str
    topic: str
    state: str
    qualifiers: str

    def check(self, text, quote):
        if (
            not all(
                isinstance(v, str) and v == v.strip()
                for v in (self.topic, self.state, self.qualifiers)
            )
            or not self.topic
            or not self.state
            or self.quote != quote
        ):
            raise ValueError("BAD_PREDICATE")
        return disclosure._quote(text, quote)


def verify(text, doc, readers, extractors):
    if len(readers) != 2 or len(extractors) != 2 or extractors[0] is extractors[1]:
        raise ValueError("PREDICATE_REVIEW_MISSING")
    evidence = []
    for r, extract in zip(readers, extractors, strict=True):
        # No gold, peer vote, or document text is passed into extraction.
        _, group, quantifier, phrase = r.population
        _, _, source_group, source_quantifier, published = r.comparison.distribution
        start = extract(published)
        end = extract(phrase)
        if not isinstance(start, Predicate) or not isinstance(end, Predicate):
            raise ValueError("MISSING_PREDICATE")
        for line, subject, extent, atom, quote in (
            (doc.text, source_group, source_quantifier, start, published),
            (text, group, quantifier, end, phrase),
        ):
            span = atom.check(line, quote)
            if (
                not semantic._apart(span, semantic._span(line, subject))
                or not semantic._apart(span, semantic._span(line, extent))
                or line[span[1] :].strip(" .。!?！？")
            ):
                raise ValueError("PARTIAL_PREDICATE")
        # Lexicons may differ across readers. Both must independently
        # preserve every facet *within* their own interpretation.
        for field in ("topic", "state", "qualifiers"):
            if getattr(start, field) != getattr(end, field):
                raise ValueError("PREDICATE_" + field.upper())
        evidence.append([published, phrase])
    return evidence


def verify_predicates(session, text, base, pair):
    result = verify_membership(session, text, base, pair)
    if result["grade"] != "O" or "disclosure" not in result:
        return result
    info = result["disclosure"]
    if not info["extent"]["population"]:
        return result
    try:
        (doc,) = [d for d in session._sources if d.identifier == info["source"]]
        info["result_citations"] = verify(text, doc, pair, session.extractors)
        return result
    except (KeyError, IndexError, AttributeError, TypeError, ValueError) as exc:
        session._evidence.pop(info["binding"], None)
        reason = str(exc)
        return dict(
            base,
            issues=[
                reason
                if isinstance(exc, ValueError) and reason.isupper()
                else "INCOMPLETE_PREDICATE"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )
