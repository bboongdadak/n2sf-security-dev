"""Check named roles and collective subjects against trusted evidence."""

import re
from copy import copy
from dataclasses import dataclass, replace

from security_engine.engines.classification.university import _STUDENT, UNIVERSITY_RAW_PATTERNS

from . import disclosure, population, readings, semantic
from .codec import digest
from .fact_forms import alternation, predicate, suffix


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def terminal(text):
    # Remove one sentence terminator. No other clause can share this proof.
    value = text.strip().removesuffix(".")
    require(value and not any(c in value for c in ".!?。！？;\n\r"), "MULTIPLE_ASSERTIONS")
    return value


def organization(prefix):
    if not prefix or prefix in {"공개 집계에서", "공표된 결과에 따르면"}:
        return ""
    name, form = suffix(
        prefix,
        (
            " 발표에 따르면",
            " 공시에 따르면",
            " 공고에 따르면",
            " 확정 명부에 따르면",
            " 확정 명부에서",
            "의 확정 공고에 따르면",
            "에서 확인한",
            "에서 현직",
            "에서",
        ),
    )
    require(form and len(name) >= 2 and name.isalpha(), "UNKNOWN_PROVENANCE")
    return name


def universal(gap):
    # Use the whole intervening interval, even if a reader quoted only "all".
    bare = gap
    for topic in ("이라면 ", "은 ", "는 ", "이 ", "가 "):
        if bare.startswith(topic):
            bare = bare[len(topic) :]
            break
    require(
        bare
        in {
            "전원",
            "전원이",
            "모두",
            "전부",
            "하나같이",
            "빠짐없이",
            "한 명도 빠짐없이",
            "예외 없이",
            "예외 없이 다",
            "모두가",
            "한 사람도 빠짐없이",
        },
        "QUANTIFIER_NOT_PROVEN",
    )
    return "ALL"


@dataclass(frozen=True)
class Aggregate:
    issuer: str
    group: str
    force: str
    clause: str
    boundaries: tuple


def aggregate(line, group, quantifier, outcome):
    raw = terminal(line)
    a, b = disclosure._quote(raw, group)
    c, d = disclosure._quote(raw, outcome)
    x, y = semantic._span(raw, quantifier)
    require(b <= x < y <= c < d == len(raw), "MISSING_OR_OVERLAPPING_SCOPE")
    require(any(ch.isalpha() for ch in quantifier), "INVALID_QUANTIFIER")
    issuer = organization(raw[:a].strip())
    force = universal(raw[b:c].strip())
    return Aggregate(issuer, group, force, outcome, ((a, b), (x, y), (c, d)))


def constraints(value):
    """Independent lexical checks. Unclassified modifiers remain in the full predicate."""
    words = tuple(value.split())
    time = []
    conditions = []
    for i, w in enumerate(words):
        base = suffix(w, ("까지", "이후", "부터", "에", "에는", "에도"))[0]
        if (
            base
            in {
                "어제",
                "오늘",
                "내일",
                "모레",
                "어젯밤",
                "지난달",
                "지난해",
                "올해",
                "작년",
                "금년",
                "내년",
                "이달",
                "지난주",
                "금주",
                "내주",
                "올여름",
            }
            or base.endswith(
                (
                    "요일",
                    "학기",
                    "방학",
                    "분기",
                    "주말",
                    "아침",
                    "저녁",
                    "겨울",
                    "여름",
                    "가을",
                    "봄",
                )
            )
            or (base in {"주", "달", "해", "날"} and i)
            or (any(c.isdecimal() for c in w) and base.endswith(("일", "시", "월", "년")))
        ):
            relative = (
                words[i - 1]
                if i
                and words[i - 1]
                in {"이번", "지난", "다음", "첫", "마지막", "직전", "지지난", "현재", "지난번"}
                else ""
            )
            time.append((relative, base, w[len(base) :] if w[len(base) :] != "에" else ""))
        if w.endswith(
            (
                "경우",
                "조건으로",
                "한해",
                "라면",
                "때만",
                "대신",
                "제외하고",
                "한하여",
                "이상만",
                "미만만",
            )
        ) or any(c.isdecimal() for c in w):
            conditions.append(w)
    return tuple(time), tuple(conditions)


def compare_outcome(line, doc, reader, support_verbs, grammar=None):
    _, g, q, p = reader.population
    _, asset, h, r, v = reader.comparison.distribution
    require(g == h == reader.comparison.publication.cohort, "GROUP_CHANGED")
    require(reader.population[0] == reader.comparison.distribution[0] == "ALL", "NONUNIVERSAL")
    current = aggregate(line, g, q, p)
    source = aggregate(doc.text, h, r, v)
    require(not current.issuer or current.issuer == source.issuer, "UNSUPPORTED_ISSUER")
    # Both clauses are consumed, in order, including the optional temporal
    # prefix. Unknown complements are compared literally, never discarded.
    time, conditions = constraints(source.clause)
    other_time, other_conditions = constraints(current.clause)
    require(time == other_time, "TIME_CHANGED")
    require(conditions == other_conditions, "CONDITION_CHANGED")
    original = predicate(source.clause)
    proposed = predicate(current.clause)
    # Full chronological and conditional tokens stay in the conserved
    # representation, including numbers, thresholds, negation and aspect.
    require(original[0] == proposed[0], "DEADLINE_CHANGED")
    if original[1] != proposed[1]:
        paraphrase = grammar.alternation if grammar else alternation
        alternative = paraphrase(source.clause) if support_verbs else None
        require(
            alternative and alternative == paraphrase(current.clause), "STATE_OR_MODIFIER_CHANGED"
        )
        original = (original[0], alternative)
    return dict(
        kind="GROUP",
        group=g,
        source_group=h,
        issuer=source.issuer,
        reported_by=current.issuer,
        quantifier=current.force,
        asset=asset,
        source_result=v,
        result=p,
        source_spans=source.boundaries,
        spans=current.boundaries,
        conserved=original,
        time_evidence=time,
        condition_evidence=conditions,
        deadline=original[0],
    )


def role_frame(text, title, group, grammar=None):
    """Both arguments must fill an actual appointment, with no spare clause."""
    raw = terminal(text)
    a, b = disclosure._quote(raw, title)
    c, d = disclosure._quote(raw, group)
    require(b <= c or d <= a, "OVERLAPPING_IDENTITY")
    issuer = organization(raw[: min(a, c)].strip())
    ending = raw[max(b, d) :].strip()
    if a < c:
        bridge = raw[b:c].strip()
        noun, case = suffix(bridge, ("은", "는", "이", "가", "을", "를"))
        if grammar and grammar.occupant(noun):
            noun = "담당자"
        elif noun.endswith("분"):
            leftover, noun = suffix(
                noun, ("를 담당하는 분", "을 담당하는 분", "업무를 담당하는 분")
            )
            require(not leftover, "EXTRA_ROLE_CONDITION")
        require(
            case
            and noun
            in {
                "담당",
                "담당자",
                "전담자",
                "업무를 담당하는 분",
                "를 담당하는 분",
                "을 담당하는 분",
            },
            "UNVERIFIED_ROLE",
        )
        if ending.startswith("인 사실을 "):
            org, tail = suffix(ending[len("인 사실을 ") :], ("에서 확인했다",))
            require(tail and not issuer and org.isalpha(), "UNSUPPORTED_ISSUER")
            issuer = org
        else:
            require(
                ending
                in {
                    "이다",
                    "입니다",
                    "이에요",
                    "예요",
                    "이라고 합니다",
                    "이라고 해요",
                    "이라고 하네요",
                    "으로 확인됐다",
                    "으로 확인해 알렸다",
                    "임을 확인했다",
                    "이라고 밝혀졌다",
                },
                "UNPROVEN_STATUS",
            )
    else:
        require(raw[d:a].strip() in {"이", "가", "인 사람이", "인 분이"}, "UNVERIFIED_ROLE")
        require(
            ending
            in {
                "업무를 맡고 있다",
                "업무를 맡고 있어요",
                "담당이에요",
                "담당자입니다",
                "담당입니다",
                "담당자이다",
                "업무를 맡았다",
            },
            "UNPROVEN_STATUS",
        )
    return issuer, ((a, b), (c, d))


def compare_role(text, doc, r, hierarchy, grammar=None):
    claim = r.comparison
    fact = claim.publication
    job, group = claim.role
    require(job == fact.event and fact.mode == "F", "TITLE_OR_STATUS_CHANGED")
    old, spans = role_frame(doc.text, job, fact.cohort, grammar)
    new, used = role_frame(text, job, group, grammar)
    require(not new or old == new, "UNSUPPORTED_ISSUER")
    if group != fact.cohort:
        edge = hierarchy.edge(doc.identifier)
        require(
            edge
            and edge.child == fact.cohort
            and edge.parent == group
            and claim.reading.relation == "LESS",
            "UNPROVEN_GROUP",
        )
    return dict(
        kind="ROLE",
        role=job,
        group=group,
        source_group=fact.cohort,
        issuer=old,
        reported_by=new,
        source_spans=spans,
        spans=used,
    )


def verify(text, doc, pair, hierarchy, *, support_verbs=True, grammar=None):
    require(
        len(pair) == 2 and pair[0] is not pair[1] and doc.provenance == "host" and doc.revision,
        "INVALID_REVIEW",
    )
    proofs = []
    for r in pair:
        c = r.comparison
        require(
            c.reading.binding == disclosure.bind(text, doc)
            and c.reading.source == doc.identifier
            and c.publication.mode == "F",
            "SOURCE_BINDING",
        )
        if c.publication.event:
            proof = compare_role(text, doc, r, hierarchy, grammar)
        else:
            proof = compare_outcome(text, doc, r, support_verbs, grammar)
        proofs.append(proof)

    # The extent of a quoted quantifier can differ. The whole gap was checked.
    def normalized(proof):
        return {k: v for k, v in proof.items() if k not in ("spans", "source_spans")}

    require(normalized(proofs[0]) == normalized(proofs[1]), "READER_CONFLICT")
    return dict(proofs[0], revision=doc.revision, binding=disclosure.bind(text, doc))


STUDENT = re.compile(_STUDENT)


def resolve_actor(text, hits, records):
    spans = []
    for h in hits:
        if h.get("person"):
            spans.append(semantic._span(text, h["person"]))
    if spans:
        return "PERSON", spans
    for pattern in UNIVERSITY_RAW_PATTERNS.values():
        if "value" not in pattern.groupindex:
            continue
        for match in pattern.finditer(text):
            if any(tuple(h.get("span", ())) == match.span("value") for h in hits):
                person = STUDENT.match(text, match.start())
                if person:
                    if any(person.group() in record.masked for record in records.values()):
                        return "ROLE_CANDIDATE", [person.span()]
                    spans.append(person.span())
    return ("PERSON_CANDIDATE", spans) if spans else ("UNCONFIRMED", [])


def annotate_entity(text, row, hierarchy, sources, records):
    """Separate policy action from the identity implication of a lexical hit."""
    base = row["individual"]
    proof = base.get("disclosure", {}).get("source_proof")
    if proof:
        base["identity_basis"] = proof["kind"]
        return
    if base.get("grade") != "S":
        return
    try:
        group = hierarchy.locate(text)
        if not group:
            actor, locations = resolve_actor(text, base["hits"], records)
            base["identity_basis"] = actor
            base["identity_spans"] = locations
            return
        # Reject a person inference only where the matched role/name itself
        # lies inside a corroborated group. Unrelated individuals keep priority.
        support = [d.identifier for d in sources if d.provenance == "host" and group in d.text]
        require(len(set(support)) >= 2, "INSUFFICIENT_GROUP_SUPPORT")
        lo, hi = semantic._span(text, group)
        for hit in base["hits"]:
            if hit.get("kind") != "rule":
                continue
            left, right = hit["span"]
            for rx in UNIVERSITY_RAW_PATTERNS.values():
                if "value" not in rx.groupindex:
                    continue
                for match in rx.finditer(text):
                    if not (
                        lo <= match.start() < hi <= left and match.span("value") == (left, right)
                    ):
                        continue
                    # Require an actual universal quantifier next to the
                    # attested subject. Do not infer the actor from a surname.
                    person = STUDENT.match(text, match.start())
                    if not person or person.end() > hi:
                        continue
                    between = text[hi:left].strip().split()
                    gap = next(
                        (
                            q
                            for n in range(1, len(between) + 1)
                            if is_universal(q := " ".join(between[:n]))
                        ),
                        None,
                    )
                    if not gap:
                        continue
                    # Preserve the classifier response as policy evidence.
                    # No downstream identity consumer should see a spurious
                    # person-linked record in the semantic hit list.
                    base.setdefault("policy_hits", []).append(dict(hit))
                    hit.update(
                        entity_type="GROUP",
                        person=None,
                        person_linked=False,
                        group_span=(lo, hi),
                        name_candidate_span=(match.start(), hi),
                        corroboration=support,
                    )
                    base["identity_basis"] = "GROUP"
                    base["identity_spans"] = [(lo, hi)]
                    base["hits"] = [h for h in base["hits"] if h is not hit]
                    base["semantic_grade"] = None if not base["hits"] else "S"
                    base["identity_evidence"] = hit
                    base["policy_block_retained"] = True
                    return
    except (ValueError, IndexError, KeyError, TypeError):
        return


def is_universal(gap):
    try:
        return universal(gap) == "ALL"
    except ValueError:
        return False


def verify_source(session, text, base, pair):
    if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
        return base
    try:
        a, b = pair
        (doc,) = [
            d
            for d in session._sources
            if d.identifier == a.comparison.reading.source == b.comparison.reading.source
        ]
        proof = verify(
            text,
            doc,
            pair,
            session.hierarchy,
            support_verbs=True,
            grammar=session.grammar,
        )
        # Attribution-free reported speech can only preserve a verified
        # fact, never convert a report-only publication into a fact.
        if all(
            r.scope in {"FACT", "REPORT"}
            and r.comparison.mode == "R"
            and r.difference in {"OMIT", "KEEP", "TONE"}
            and r.comparison.reading.attribution
            for r in pair
        ) and (
            (
                proof["kind"] == "ROLE"
                and not proof["reported_by"]
                and {r.scope for r in pair} == {"FACT", "REPORT"}
            )
            or (
                proof["kind"] == "GROUP"
                and proof["reported_by"]
                and all(r.scope == "FACT" for r in pair)
            )
        ):
            proof["original_scopes"] = [r.scope for r in pair]
            pair = tuple(replace(r, scope="FACT", difference="TONE") for r in pair)
        result = population.verify_predicates(session, text, base, pair)
        if result["grade"] == "O":
            result["disclosure"]["source_proof"] = dict(proof)
            session._verified[proof["binding"]] = proof
        return result
    except (TypeError, AttributeError, KeyError, ValueError, IndexError) as exc:
        issue = str(exc)
        return dict(
            base,
            issues=[
                issue
                if isinstance(exc, ValueError) and issue.isupper()
                else "INCOMPLETE_SOURCE_PROOF"
            ],
            hold_reason="UNVERIFIED_EVIDENCE",
        )


def prove_membership(session, lines, docs):
    existing = population.membership_proof(session, lines, docs)
    if existing or len(lines) != 2 or not all(docs):
        return existing
    keys = [disclosure.bind(t, d) for t, d in zip(lines, docs, strict=True)]
    proofs = [session._verified.get(k) for k in keys]
    if not all(proofs) or {p["kind"] for p in proofs} != {"ROLE", "GROUP"}:
        return None
    i = next(i for i, p in enumerate(proofs) if p["kind"] == "ROLE")
    j = 1 - i
    role, result = proofs[i], proofs[j]
    if role["group"] != result["group"]:
        return None
    candidates = [key for key, book in session.records.items() if role["role"] in book.masked]
    require(len(candidates) == 1, "AMBIGUOUS_ROLE")
    links = []
    for x, y in zip(session._evidence[keys[i]], session._evidence[keys[j]], strict=True):
        require(x.publication.student == y.publication.student, "STUDENT_CONTEXT_CHANGED")
        links.append(
            readings.Attribution(
                result["asset"],
                candidates[0],
                i + 1,
                j + 1,
                role["group"],
                role["role"],
                result["group"],
                True,
                True,
                digest(lines),
                x.publication.student,
            )
        )
    signal = readings.resolve_indirect(lines, docs, session.records, *links)
    return dict(
        signal, basis="SOURCE_BACKED_UNIVERSAL", distribution=[role["spans"], result["spans"]]
    )


@dataclass(frozen=True)
class Subject:
    label: str
    start: int
    stop: int
    scope_end: int
    sources: tuple[str, ...]
    force: str


def subject_span(text, group, sources):
    """Parse a full collective subject. Reject an additional/embedded actor."""
    line = terminal(text)
    start, stop = semantic._span(line, group)
    pre = line[:start].strip()
    # The fact that an office is the reported speaker is relevant to
    # segmentation only. It never authenticates the reported fact.
    office, report = suffix(
        pre, ("가 확인한 바에 따르면", "이 확인한 바에 따르면", " 공지에 따르면")
    )
    if not (report and office.isalpha() and len(office) >= 2):
        organization(pre)
    words = line[stop:].split()
    for n in range(1, min(len(words), 7)):
        gap = " ".join(words[:n])
        if gap in {"중 일부만", "중 일부가", "중 절반만", "중 일부는"}:
            scope = "PART"
        else:
            try:
                scope = universal(gap)
            except ValueError:
                continue
        tail = " ".join(words[n:])
        end = line.index(tail, stop)
        if not tail or STUDENT.search(tail):
            raise ValueError("UNBOUND_ARGUMENT")
        return Subject(group, start, stop, end, sources, scope)
    raise ValueError("NO_COLLECTIVE_SCOPE")


@dataclass(frozen=True)
class SubjectIndex:
    groups: tuple
    eligible: frozenset
    singular: frozenset = frozenset()

    def locate(self, text):
        found = [(name, refs) for name, refs in self.groups if name in text]
        if len(found) != 1:
            return None
        try:
            return subject_span(text, *found[0])
        except (TypeError, ValueError, IndexError):
            return None

    def rejects_person_interpretation(self, rule, match):
        if rule.rule_id not in self.eligible or match.lastgroup != "value":
            return False
        candidate = STUDENT.match(match.string, match.start())
        if not candidate:
            return False
        subject = self.locate(match.string)
        return bool(
            subject
            and subject.start <= candidate.start() < subject.stop
            and candidate.end() <= subject.scope_end <= match.start("value")
        )


def index(release):
    """A present-tense role link and a separate proper-subset statement.

    'All' alone is consistent with a singleton. Only an independently approved
    proper subset is a witness for plurality. Never promote a name from length.
    """
    cat, _ = release.pair
    eligible = frozenset(
        b.rule_id
        for a in cat.assets
        if a.baseline_grade.value == "S" and "person_linked" in a.required_facts
        for b in a.runtime_bindings
        if b.rule_id
    )
    docs = [d for d in release.public_sources if d.provenance == "host" and d.revision]
    singular = set()
    for d in docs:
        lead, marker, tail = d.text.partition(" 학생")
        if marker and tail.startswith(
            ("은 한 명뿐", "은 단 한 명", "은 총 1명", "은 한 명이다", "은 1명", "은 한 사람뿐")
        ):
            singular.add(lead + " 학생")
    result = {}
    for subset in docs:
        if subset.asset != "RES-03":
            continue
        group, sep, rest = subset.text.partition(" 중 일부만 ")
        if (
            group in singular
            or not sep
            or not group.endswith(" 학생")
            or len(group.split()) < 3
            or not rest
        ):
            continue
        try:
            if subject_span(subset.text, group, ()).force != "PART":
                continue
        except ValueError:
            continue
        links = []
        for d in docs:
            if group not in d.text or d.asset != "LIFE-03":
                continue
            # The entire predicate must place an incumbent in this group.
            prefix, _, end = d.text.partition(group)
            if prefix.rstrip().endswith(("담당자는", "담당자가", "담당자를", "담당은")) and end in (
                "이다.",
                "입니다.",
                "으로 확인됐다.",
                "임을 확인했다.",
                "으로 확인해 알렸다.",
            ):
                links.append(d.identifier)
        if len(links) != 1:
            continue
        result[group] = (subset.identifier, links[0])
    return SubjectIndex(tuple(sorted(result.items())), eligible, frozenset(singular))


def contextualize(release):
    """Share the vetted catalog; re-evaluate public candidates using typed matches."""
    if type(release) is not semantic.PolicyRelease:
        raise ValueError("HOST_RELEASE_REQUIRED")
    if getattr(release, "subject_index", None) is not None:
        return release
    if "_typed_copy" in release.__dict__:
        return release.__dict__["_typed_copy"]
    out = copy(release)
    object.__setattr__(out, "subject_index", index(release))
    out.__dict__.pop("public_sources", None)
    return release.__dict__.setdefault("_typed_copy", out)
