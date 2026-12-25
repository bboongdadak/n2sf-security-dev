"""Opt-in sequential reader for reviewed scholarship statistics and records.

Host assertions are independent of the two text readers. Never derive an
anonymity approval, a confidentiality designation or a new asset from a vote."""

from copy import copy
from dataclasses import dataclass, replace

from . import (
    alignment,
    disclosure,
    grounding,
    input_evidence,
    policy,
    population,
    readings,
    semantic,
    source_proof,
)
from .codec import digest
from .flow import Authority, fingerprint
from .source_proof import require


@dataclass(frozen=True)
class AggregateSubjects(source_proof.SubjectIndex):
    """An asset detector can capture a status, a score or an amount.
    Validate the actual capture boundary against a certified collective.
    """

    certified: frozenset = frozenset()

    def rejects_person_interpretation(self, rule, match):
        if super().rejects_person_interpretation(rule, match):
            return True
        if rule.rule_id not in self.eligible or not match.lastgroup:
            return False
        subject = self.locate(match.string)
        if not subject or subject.label not in self.certified:
            return False
        owner = source_proof.STUDENT.match(match.string, match.start())
        return bool(
            owner
            and subject.start <= owner.start()
            and owner.end() == subject.stop
            and subject.scope_end <= match.start(match.lastgroup)
        )


@dataclass(frozen=True, init=False)
class Archive:
    """Pin each accepted aggregate to its exact release, authority and bytes."""

    release: semantic.PolicyRelease
    authority: Authority
    sources: tuple
    typed: semantic.PolicyRelease

    def __init__(self, release, authority):
        _, rules = release.pair
        lookup = {a.rule_id: a.text for a in rules.public_approvals}
        docs = []
        for entry in semantic.loads(release.fields_json):
            text = lookup.get(entry["rule"])
            if (
                entry["asset"] != "SCH-28"
                or not text
                or entry["digest"] != digest(text)
                or entry["parts"] != [["notice", "anchor", text]]
            ):
                continue
            result = authority.individual(text, release=release)
            if (
                result["grade"] != "O"
                or result["classifier"]["rules"] != [entry["rule"]]
                or [h["asset"] for h in result["hits"]] != ["SCH-28"]
            ):
                continue
            docs.append(
                grounding.Source(
                    entry["rule"],
                    "SCH-28",
                    text,
                    (grounding.Part("notice", "anchor", text),),
                    rules.version + "-" + digest(text)[:16],
                    "host",
                )
            )
        for attr in ("identifier", "text"):
            require(len({getattr(s, attr) for s in docs}) == len(docs), "AMBIGUOUS_REVIEW")
        object.__setattr__(self, "release", release)
        object.__setattr__(self, "authority", authority)
        object.__setattr__(self, "sources", tuple(docs))
        # Keep release metadata and all original classifications. A second
        # signed statement about a proper subset proves the group is plural.
        typed = copy(source_proof.contextualize(release))
        idx = typed.subject_index
        groups = dict(idx.groups)
        certified = set()
        for subset in docs:
            group, sep, tail = subset.text.partition(" 중 일부만 ")
            if (
                not sep
                or not tail
                or group in idx.singular
                or len(group.split()) < 3
                or not group.endswith(" 학생")
            ):
                continue
            roles = [
                d
                for d in typed.public_sources
                if d.asset == "LIFE-03"
                and d.provenance == "host"
                and d.text.endswith(
                    ("담당자는 " + group + "이다.", "담당자는 " + group + "입니다.")
                )
            ]
            if len(roles) != 1:
                continue
            try:
                subject = source_proof.subject_span(subset.text, group, ())
            except ValueError:
                continue
            if subject.force == "PART":
                groups[group] = (subset.identifier, roles[0].identifier)
                certified.add(group)
        object.__setattr__(
            typed,
            "subject_index",
            AggregateSubjects(
                tuple(sorted(groups.items())), idx.eligible, idx.singular, frozenset(certified)
            ),
        )
        object.__setattr__(self, "typed", typed)


@dataclass(frozen=True)
class BoundAuthority(Authority):
    """Preserve the source handle lost when Authority finishes an anonymity check."""

    sources: tuple = ()

    def individual(self, text, *, release=None):
        row = super().individual(text, release=release)
        if row["grade"] == "O" and len(row["hits"]) == 1:
            hit = row["hits"][0]
            for doc in self.sources:
                if hit["asset"] == doc.asset and text == doc.text and hit["kind"] == "authority":
                    hit.update(
                        reason=doc.identifier, revision=doc.revision, anonymity_reviewed=True
                    )
        return row


def _window(text, c):
    # The reader may send a whole e-mail. Rebind to exactly one complete
    # sentence only if it contains every cited field and the owner.
    if c.scope != text or c.focus:
        return c
    quotes = [getattr(c, k) for k in ("context", "person", "value", *input_evidence.EXTRA)]
    candidates = [
        part.strip() for _, part in policy._parts(text) if all(q in part for q in quotes if q)
    ]
    if len(candidates) != 1:
        return c
    return c.model_copy(update={"scope": candidates[0]})


def _scoped(text, base, pair):
    """Check one complete sentence locally, return positions in the original."""
    a, b = pair
    require(
        a.scope == b.scope and a.scope in [t.strip() for _, t in policy._parts(text)],
        "CROSS_RECORD",
    )
    offset = semantic._span(text, a.scope)[0]
    item = semantic.policies()[0].asset(a.asset)
    require(item and item.baseline_grade.value == "S", "INVALID_ASSET")
    hits = []
    for c in pair:
        # Honor a role embedded in the quoted context. The entire title is
        # retained as evidence, not an arbitrary substring extracted from it.
        if (
            c.student
            and c.context.endswith(c.student)
            and c.context != c.student
            and c.context.isalpha()
        ):
            c = c.model_copy(update={"student": c.context})
        spans = input_evidence._bind(
            c.scope, c, item, allow_nested=True, allow_title=True, allow_container=True
        )
        absolute = {k: (lo + offset, hi + offset) for k, (lo, hi) in spans.items()}
        hit, _ = input_evidence._check(text, c, item, absolute)
        require(hit, "INSUFFICIENT_EVIDENCE")
        hits.append(hit)
    require(not semantic._apart(*(h["span"] for h in hits)), "VALUE_CONFLICT")
    return semantic._describe(
        dict(
            policy.report([hits[0]], base["category"]),
            classifier=base["classifier"],
            issues=[],
            paired=hits,
        )
    )


def _identity(text, base, pair):
    """Only a dual-cited identity can survive a disputed predicate."""
    a, b = pair
    require(
        a.person.isalpha() and len(a.person) >= 2 and (a.student or b.student), "UNBOUND_PERSON"
    )
    optional = (
        "student_context_verified" not in semantic.policies()[0].asset(a.asset).required_facts
    )
    who = semantic._span(text, a.person)
    # Resolve repeated substrings using the independently quoted title boundary.
    markers = []
    for c in pair:
        require(c.scope in text and c.person in c.scope and c.student in c.scope, "UNBOUND_PERSON")
        if not c.student:
            require(optional and c.identity == "NONE", "UNBOUND_PERSON")
            continue
        locations = []
        at = 0
        while (at := text.find(c.student, at)) != -1:
            end = at + len(c.student)
            if at == 0 or not text[at - 1].isalpha() or at == who[1]:
                locations.append((at, end))
            at = end
        # The same word can occur in the case description and in the title.
        # Anchor it to the shared title immediately adjoining the cited name.
        if c.context.endswith(c.student) and c.context.isalpha() and c.context != c.student:
            start, stop = semantic._span(text, c.context)
            if stop <= who[0] and not text[stop : who[0]].strip():
                locations = [(stop - len(c.student), stop)]
        if len(locations) > 1:
            locations = [
                loc
                for loc in locations
                if any(
                    pos <= min(who[0], loc[0]) and max(who[1], loc[1]) <= pos + len(part)
                    for pos, part in policy._parts(text)
                )
            ]
        require(len(locations) == 1, "AMBIGUOUS_TITLE")
        markers.append(locations[0])
    require(semantic._student_scope(text, who, markers), "UNBOUND_STUDENT")
    role = (max(i for i, _ in markers), min(j for _, j in markers))
    if text[slice(*role)].endswith(" 학생"):
        role = (role[1] - len("학생"), role[1])
    require(text[slice(*role)] == "학생" and semantic._apart(who, role), "ROLE_CONFLICT")
    lo, hi = sorted([who, role])
    gap = text[lo[1] : hi[0]]
    adjacent = gap.strip() in ("", ",") and not policy.BOUNDARY.search(gap)
    if role == lo and gap.strip() in ("은", "는", "이", "가") and gap.endswith(" "):
        adjacent = not policy.BOUNDARY.search(gap)
    if len(markers) == 1:
        # Optional role field was omitted on a non-student-specific asset.
        # Only a directly adjoining title in the original may recover the
        # protected name; never assign the neighboring financial/medical value.
        require(
            adjacent
            and not gap.strip()
            and all(c.value and c.value in text and c.context in text for c in pair)
            and not semantic._apart(*(semantic._span(text, c.value) for c in pair)),
            "INCOMPLETE_IDENTITY",
        )
    # An explicit name claim and a shared identity field may also arrive in
    # adjacent key/value lines. Do not recover any sensitive attribute from it.
    named = all(
        c.asset == "SCH-10"
        and c.identity == "STUDENT"
        and c.person == c.value
        and c.student in c.context
        and c.context in c.scope
        for c in pair
    )
    joint = any(
        c.context != c.student
        and c.student in c.context
        and c.context in text
        and c.context.strip() != c.student
        for c in pair
    )
    # Inline or line-oriented record: both readers cite the same value
    # immediately adjacent to its owner, plus a shared field heading. Only
    # recover identity. An attribute spanning two records stays unverified.
    row_bound = False
    if joint and not named and a.value == b.value and a.value and a.value != a.person:
        val = semantic._span(text, a.value)
        start, stop = sorted([who, val])
        row_bound = (
            semantic._apart(who, val)
            and semantic._apart(role, val)
            and (not text[start[1] : stop[0]].strip(" |:：,\t"))
            and all(c.context in text and c.student in c.context for c in pair)
        )
    # Consecutive, single-record fields may provide the role above a
    # quoted name. A second row or an intervening sentence breaks the link.
    lines = text.splitlines()
    table = False
    if len(lines) >= 3 and role == lo and a.value == b.value and a.context == b.context:
        title = [i for i, t in enumerate(lines) if a.student in t]
        owner = [i for i, t in enumerate(lines) if a.person in t]
        table = (
            len(title) == len(owner) == 1
            and owner[0] == title[0] + 1
            and len(lines[owner[0]].split()) == 2
            and lines[owner[0]].split()[-1] == a.person
            and a.context
            and a.value
            and a.context in text
            and a.value in text
            and text.index(a.context) > who[1]
            and text.index(a.value) > who[1]
            and not policy.BOUNDARY.search(lines[title[0]])
        )
    require(
        adjacent
        or table
        or (
            (named and joint or row_bound)
            and sum(bool(v.strip()) for _, v in policy._parts(gap)) <= 2
            and len(list(policy.BOUNDARY.finditer(gap.strip().replace(".\n", "\n")))) <= 1
        ),
        "UNBOUND_STUDENT",
    )
    item = semantic.policies()[0].asset("SCH-10")
    evidence = []
    for c in pair:
        name = c.model_copy(
            update=dict(
                asset="SCH-10",
                identity="STUDENT",
                context="학생",
                student="학생",
                value=c.person,
                focus="",
                record="",
                nonpublic="",
                detail="",
                roster="",
            )
        )
        h, _ = input_evidence._check(
            text, name, item, dict(person=who, value=who, student=role, context=role)
        )
        require(h, "UNVERIFIED_IDENTITY")
        evidence.append(h)
    return semantic._describe(
        dict(
            policy.report([evidence[0]], base["category"]),
            classifier=base["classifier"],
            issues=[] if named else ["NAME_ONLY"],
            paired=evidence,
            identity_basis="ORIGINAL_TITLE" if len(markers) == 1 else "PAIRED_TITLE",
        )
    )


def _record(text, base, pair):
    a, b = pair
    if not all(isinstance(x, input_evidence.Evidence) for x in pair):
        return dict(base, issues=["RECORD_DISAGREEMENT"])
    require(
        a is not b
        and a.state == b.state == "asserted"
        and (a.asset, a.person) == (b.asset, b.person),
        "RECORD_DISAGREEMENT",
    )
    candidates = [_window(text, c) for c in pair]
    if a.person:
        item = semantic.policies()[0].asset(a.asset)
        require(
            item
            and "person_linked" in item.required_facts
            and item.baseline_grade.value == "S"
            and a.person.isalpha(),
            "UNSUPPORTED_OWNER",
        )
        if a.asset == "SCH-10":
            require(
                all(c.identity == "STUDENT" and c.value == c.person for c in pair), "ROLE_CONFLICT"
            )
        try:
            return _scoped(text, base, candidates)
        except ValueError:
            # A student label is optional for an income, medical or form
            # record. If both reviewers omit it, require a direct typed
            # apposition in the message, not the nearest student in the file.
            if (
                not a.student
                and not b.student
                and "student_context_verified" not in item.required_facts
            ):
                start, stop = semantic._span(text, a.person)
                role = semantic._span(text, "학생")
                require(
                    (
                        role[1] < start
                        and text[role[1] : start].isspace()
                        or stop < role[0]
                        and text[stop : role[0]].isspace()
                    )
                    and all(c.scope == text and c.context in text and c.value in text for c in pair)
                    and not semantic._apart(*(semantic._span(text, c.value) for c in pair)),
                    "NO_EXPLICIT_TITLE",
                )
                first = a.model_copy(update={"student": "학생"})
                return _identity(text, base, (first, b))
            return _identity(text, base, pair)
    require(a.asset == "SCH-21", "NO_PERSON_LINK")
    # Disclosure restriction, record and operative content must belong
    # to the same quoted record or a header and its immediate continuation.
    item = semantic.policies()[0].asset(a.asset)
    evidence = []
    for c in pair:
        require(c.scope == text and not c.student and not c.focus, "INVALID_RECORD_SCOPE")
        spans = {
            k: semantic._span(text, getattr(c, k))
            for k in ("context", "record", "nonpublic", "value")
        }
        header = [spans[k] for k in ("context", "record", "nonpublic")]
        sections = [(i, i + len(p)) for i, p in policy._parts(text) if p.strip()]

        def locate(span, sections=sections):
            (n,) = [j for j, (u, v) in enumerate(sections) if u <= span[0] < span[1] <= v]
            return n

        context, record, private = map(locate, header)
        value = locate(spans["value"])
        leading = record == private and context <= record <= value <= context + 1
        # A complete quoted body may be closed by a record attestation
        # immediately after it. Never span additional unquoted assertions.
        trailing = False
        if context == private and value == private + 1 and record in (value, value + 1):
            lower, upper = sections[value]
            _, finish = sections[record]
            body = text[lower:finish]
            trailing = any(
                body.lstrip().startswith(left)
                and body.count(right) == 1
                and body.index(right) < spans["record"][0] - lower
                and body.index(right) >= spans["value"][1] - lower
                for left, right in (("“", "”"), ("‘", "’"), ("「", "」"))
            )
        # Treat the non-public header and completed record as the key
        # when both independent readings cite the same decision verbatim.
        same_record = all(getattr(a, k) == getattr(b, k) for k in ("nonpublic", "record", "value"))
        bounded = (
            same_record
            and private <= context <= value
            and value - private in (0, 1)
            and private <= record <= value + 1
            and (record <= value or (context == private and len(sections) == record + 1))
        )
        require(
            (leading or trailing or bounded)
            and all(semantic._apart(s, spans["value"]) for s in header)
            and semantic._apart(spans["nonpublic"], spans["record"])
            and spans["record"] != spans["context"],
            "RECORD_SCOPE",
        )
        hit, _ = input_evidence._check(text, c, item, spans)
        require(hit is not None, "MISSING_RECORD_FACT")
        evidence.append(hit)
    require(
        all(
            not semantic._apart(*(e["citations"][k] for e in evidence))
            for k in (
                ("value", "nonpublic", "record")
                if same_record
                else ("value", "context", "nonpublic", "record")
            )
        ),
        "RECORD_DISAGREEMENT",
    )
    return semantic._describe(
        dict(
            policy.report([evidence[0]], base["category"]),
            classifier=base["classifier"],
            issues=[],
            paired=evidence,
        )
    )


def review_history(session, lines, docs, fields, generate):
    if not any(d and d.identifier in session._stats for d in docs):
        return alignment.review_history(session, lines, docs, fields, generate)
    try:
        require(len(lines) == 2 and all(docs), "STATISTIC_SCOPE_REVIEW")
        # A whole approved procedural notice has its own provenance.
        # Do not force a role proof for a non-membership publication.
        # The normal two-reader history check (including disagreement,
        # attribution and designation checks) still has to pass.
        for i, doc in enumerate(docs):
            if (
                doc.asset in {"SCH-24", "SCH-25", "SCH-26", "SCH-30"}
                and doc.provenance == "host"
                and doc.text == lines[i]
                and doc.membership == "none"
                and not doc.join_profile
                and docs[1 - i].identifier in session._stats
            ):
                stat = read_bound(session, lines[1 - i], docs[1 - i])
                require(
                    stat["kind"] == "GROUP"
                    and stat["group"] not in doc.text
                    and not any(
                        p["kind"] == "ROLE" and p["role"] in doc.text
                        for p in session._verified.values()
                    ),
                    "UNRESOLVED_GROUP",
                )
                return alignment.review_history(session, lines, docs, fields, generate)
        proofs = [read_bound(session, t, d) for t, d in zip(lines, docs, strict=True)]
        (i,) = [n for n, p in enumerate(proofs) if p["kind"] == "ROLE"]
        j = 1 - i
        role, stat = proofs[i], proofs[j]
        require(
            stat["kind"] == "GROUP"
            and docs[j].asset == "SCH-28"
            and role["group"] == stat["group"]
            and stat["quantifier"] == "ALL"
            and stat["asset"] == "SCH-19",
            "UNPROVEN_MEMBERSHIP",
        )
        votes = [ch(tuple(lines)).indirect for ch in session.channels]
        require(
            all(
                v
                and v.link == i + 1
                and v.outcome == j + 1
                and v.student == "학생"
                and v.asset == stat["asset"]
                and v.event == role["role"]
                and v.cohort == v.qualification == stat["group"]
                for v in votes
            ),
            "INCOMPLETE_ATTRIBUTION",
        )
        # The work title itself can contain the same student noun.
        # Use the verified group to locate its embedded status in both
        # sources. Never resolve an ambiguous occurrence by position.
        require(
            role["group"].endswith(" 학생") and all(d.text.count(role["group"]) == 1 for d in docs),
            "AMBIGUOUS_ROLE_TITLE",
        )
        anchored = [replace(v, student=v.cohort) for v in votes]
        hit = readings.resolve_indirect(lines, docs, session.records, *anchored)
        hit.update(basis="VERIFIED_AGGREGATE", anchors=proofs)
        return [hit], [], session._reviewed | {digest(lines)}
    except (TypeError, AttributeError, KeyError, ValueError, IndexError) as e:
        code = str(e) if isinstance(e, ValueError) and str(e).isupper() else "UNRESOLVED_GROUP"
        return [], [code], session._reviewed


def proof_for(session, text, doc, pair):
    require(
        pair[0] is not pair[1]
        and all(
            r.scope == "FACT"
            and r.difference == "KEEP"
            and r.comparison.mode == "F"
            and r.comparison.reading.relation == "SAME"
            and r.comparison.reading.reason.strip()
            and r.comparison.publication.citation == doc.text
            for r in pair
        ),
        "SCOPE_DISAGREEMENT",
    )
    proof = source_proof.verify(
        text, doc, pair, session.hierarchy, support_verbs=False, grammar=session.grammar
    )
    if doc.asset == "SCH-28":
        require(
            not any(
                w in proof["group"].split()
                for w in ("단독", "유일한", "혼자", "1인", "일인", "한명")
            ),
            "UNCERTAIN_CARDINALITY",
        )
        require(
            proof["kind"] == "GROUP"
            and proof["quantifier"] == "ALL"
            and proof["result"] == proof["source_result"]
            and proof["group"].endswith(" 학생")
            and len(proof["group"].split()) >= 3
            and proof["group"] not in session._release.subject_index.singular
            and all(x.comparison.publication.student == "학생" for x in pair),
            "UNPROVEN_DISTRIBUTION",
        )
        proof["predicates"] = population.verify(text, doc, pair, session.extractors)
    return proof


def read_bound(session, text, doc):
    key = disclosure.bind(text, doc)
    proof = session._verified.get(key) or session._anchors.get(key)
    if proof is None:
        require(text == doc.text, "UNBOUND_TEXT")
        pair = tuple(f(text) for f in session.comparisons)
        proof = proof_for(session, text, doc, pair)
        session._anchors[key] = proof
    return proof


def aggregate(session, text, base, doc, pair):
    proof = proof_for(session, text, doc, pair)
    registry = session._authority.registry
    if registry and any(
        any(ref == doc.identifier for ref, _, _ in entry.links) for entry in registry.records
    ):
        raise ValueError("DESIGNATION_REVIEW_REQUIRED")
    catalog = session._release.pair[0]
    approved = [
        a
        for a in session._authority.approvals
        if a.asset == doc.asset and a.fingerprint == fingerprint(doc.text)
    ]
    require(len(approved) == 1, "AMBIGUOUS_REVIEW")
    facts = approved[0].facts
    result = semantic.assess_verified_asset(catalog, doc.asset, facts, profile="baseline")
    require(
        result.recommended_grade
        and result.recommended_grade.value == "O"
        and not result.review_required,
        "ANONYMITY_REVIEW",
    )
    session._verified[proof["binding"]] = proof
    hit = dict(
        asset=doc.asset,
        baseline="O",
        candidate="O",
        confirmed=True,
        kind="grounded",
        reason="SOURCE_FACTS",
        quote=text,
        span=(0, len(text)),
        fields=[],
        source=doc.identifier,
        revision=doc.revision,
        provenance=doc.provenance,
        checked=sorted(facts),
        proof="REVIEWED_STATISTIC",
        witnesses=proof,
    )
    return semantic._describe(
        dict(
            policy.report([hit]),
            classifier=base["classifier"],
            public_basis="SOURCE_FACTS",
            assessment=result.model_dump(mode="json"),
        )
    )


def review_individual(session, text, base, generate, captured, audit):
    if base["grade"] or base["hits"]:
        return base
    try:
        pair = tuple(read(text) for read in session.comparisons)
        if any(isinstance(c, input_evidence.Evidence) for c in pair):
            require(not session._release.subject_index.locate(text), "COLLECTIVE_SUBJECT")
            return _record(text, base, pair)
        stat = session._stats.get(pair[0].comparison.reading.source)
        if stat:
            return aggregate(session, text, base, stat, pair)
        result = session.assess_public(text, base, pair)
        if result["grade"] == "O" and any(p[0] == "PART" for p in result.get("partition", ())):
            readings.check_projection(text, session.metric(text))
        return result
    except (ValueError, KeyError, IndexError, TypeError, AttributeError) as e:
        code = str(e) if isinstance(e, ValueError) and str(e).isupper() else "MISSING_EVIDENCE"
        return dict(base, issues=[code], hold_reason="UNVERIFIED_EVIDENCE")
