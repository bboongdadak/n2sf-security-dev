"""Compare actor, event and result in their original context."""

from dataclasses import asdict, dataclass

from . import alignment, disclosure, frames, population, readings, semantic, source_proof
from .fact_forms import declarative, suffix
from .source_proof import require


@dataclass(frozen=True)
class Event:
    actor: str
    population: str
    speaker: str
    temporal: tuple
    conditions: tuple
    arguments: tuple
    patient: str
    operator: str
    negative: bool
    completed: bool

    @classmethod
    def read(cls, claim):
        # Keep every token, even modifiers unknown to the calendar parser.
        time, conditions = source_proof.constraints(claim.clause)
        *args, verb = declarative(claim.clause).split()
        head, case = suffix(args[-1] if args else "", ("을", "를"))
        neg = any(
            w in {"안", "못"} or w.endswith(("하지", "않았다", "못했다")) for w in [*args, verb]
        )
        return cls(
            claim.group,
            claim.force,
            claim.issuer,
            time,
            conditions,
            tuple(args),
            head if case else "",
            verb,
            neg,
            len(verb) > 1
            and verb.endswith("다")
            and "가" <= verb[-2] <= "힣"
            and (ord(verb[-2]) - ord("가")) % 28 == 20,
        )


def relation(source, current, asset):
    """Resolve a light verb directionally, never infer the source from the paraphrase.

    The institution's marked transitive verb anchors the argument structure.
    Opposite directions, changed objects, another speaker or uncertain results
    do not get a semantic-distance fallback.
    """
    src, dst = Event.read(source), Event.read(current)
    require(src.actor == dst.actor and src.population == dst.population == "ALL", "ACTOR_SCOPE")
    require(not dst.speaker or dst.speaker == src.speaker, "UNSUPPORTED_ISSUER")
    require(src.temporal == dst.temporal and src.conditions == dst.conditions, "QUALIFIER_CHANGE")
    if source.clause != current.clause and frames.finite(source.clause) == frames.finite(
        current.clause
    ):
        return dict(direction="REGISTER", source=asdict(src), message=asdict(dst), asset=asset)
    typed = frames.align(src, dst, asset)
    if typed:
        return dict(direction=typed, source=asdict(src), message=asdict(dst), asset=asset)
    if asset == "SCH-18" and src.operator == "신청했다":
        # Still requires the complete old application/time proof.
        return None
    if src.operator == dst.operator or "냈다" not in (src.operator, dst.operator):
        return None
    require(
        dst.operator == "냈다"
        and src.completed
        and dst.completed
        and not src.negative
        and not dst.negative,
        "UNSUPPORTED_DIRECTION",
    )
    if (
        asset == "ACA-02"
        and src.operator == "제출했다"
        and not src.patient
        and source_proof.predicate(source.clause) == source_proof.predicate(current.clause)
        and source_proof.predicate(source.clause)[0]
    ):
        # The legacy parser proves a relocated deadline and the full event.
        return None
    require(
        src.arguments == dst.arguments and src.patient and src.patient == dst.patient,
        "TRANSITIVE_ARGUMENTS",
    )
    require(src.actor.endswith(" 학생") and len(src.actor.split()) >= 3, "UNVERIFIED_ACTOR")
    # An identical bare object is not enough to disambiguate a light verb.
    require(
        len(src.arguments) > 1
        and not any(
            w.endswith(("대신", "대리로", "라면", "한다면", "하려고")) for w in src.arguments
        ),
        "MISSING_EVENT_CONTEXT",
    )
    item = semantic.policies()[0].asset(asset)
    require(
        item and item.baseline_grade.value == "S" and "person_linked" in item.required_facts,
        "UNSUPPORTED_ACTION",
    )
    monetary = src.patient.endswith(("금", "료", "비", "세", "이자"))
    if src.operator == "제출했다":
        # An assessed learner deliverable distinct from an amount, publication,
        # question or document issued to someone. The full case-marked nominal
        # chain must be conserved, not merely its head or a list of task names.
        require(
            asset == "ACA-02"
            and not monetary
            and "student_context_verified" in item.required_facts,
            "WRONG_ARGUMENT_DOMAIN",
        )
        # Bound the class of deliverables. Unknown nouns do not inherit a
        # submission sense merely because they share a transitive case.
        require(
            (
                source_proof.predicate(source.clause) == source_proof.predicate(current.clause)
                or src.patient.endswith(
                    (
                        "과제",
                        "도면",
                        "자료",
                        "일지",
                        "보고서",
                        "계획서",
                        "기록지",
                        "서류",
                        "신청서",
                        "답안지",
                        "작업물",
                        "결과물",
                        "표",
                        "목록",
                        "파일",
                        "설계서",
                        "명세서",
                        "차트",
                        "기록부",
                    )
                )
            )
            and src.patient
            not in {"투표", "수표", "지도", "보도", "발표", "차표", "상표", "광고", "속도"},
            "UNVERIFIED_DELIVERABLE",
        )
        require(
            len(src.patient) >= 2
            and (
                src.temporal
                or (src.speaker and src.speaker == dst.speaker)
                or source_proof.predicate(source.clause) == source_proof.predicate(current.clause)
            ),
            "UNANCHORED_COMPLETION",
        )
        direction = "LEARNER_TO_ASSESSOR"
    elif src.operator == "납부했다":
        require(monetary and asset in {"FIN-02", "SCH-07"}, "WRONG_ARGUMENT_DOMAIN")
        direction = "PAYER_TO_INSTITUTION"
    else:
        raise ValueError("UNSUPPORTED_ACTION")
    return dict(direction=direction, source=asdict(src), message=asdict(dst), asset=asset)


def event_proof(text, doc, r):
    c = r.comparison
    require(
        c.reading.binding == disclosure.bind(text, doc)
        and c.reading.source == doc.identifier
        and doc.provenance == "host"
        and doc.revision
        and c.publication.mode == "F",
        "SOURCE_BINDING",
    )
    force, actor, q, outcome = r.population
    other, asset, who, quant, verb = c.distribution
    require(actor == who == c.publication.cohort and force == other == "ALL", "ACTOR_SCOPE")
    before = frames.issuer_clause(doc.text, who, quant, verb)
    after = frames.issuer_clause(text, actor, q, outcome)
    licensed = relation(before, after, asset)
    if not licensed:
        if " 공지에 따르면 " not in doc.text:
            return None
        require(" 공지에 따르면 " in text or not after.issuer, "SOURCE_CHANNEL_CHANGED")
        require(
            source_proof.predicate(before.clause) == source_proof.predicate(after.clause),
            "OUTCOME_CHANGE",
        )
        licensed = dict(
            direction="CANONICAL",
            source=asdict(Event.read(before)),
            message=asdict(Event.read(after)),
            asset=asset,
        )
    require(c.publication.citation == doc.text and actor.endswith(" 학생"), "GROUP_SOURCE")
    return dict(
        kind="GROUP",
        asset=asset,
        group=actor,
        source_group=who,
        binding=c.reading.binding,
        revision=doc.revision,
        spans=after.boundaries,
        source_spans=before.boundaries,
        relation=licensed,
        quantifier=force,
    )


def verify_event(session, text, base, pair):
    try:
        if base["grade"] or base["hits"] or base.get("hold_reason") == "ANONYMITY_REVIEW":
            return base
        events = []
        for r in pair:
            c = r.comparison
            if c.distribution:
                require(
                    c.publication.cohort == c.distribution[2]
                    and c.publication.student
                    and (
                        c.publication.cohort.endswith(" " + c.publication.student)
                        or pinned_child(session, c)
                    ),
                    "UNVERIFIED_ACTOR",
                )
                # A name alone, or an explicitly singular group, cannot be
                # promoted by two identical population labels.
                group = c.publication.cohort
                require(
                    group not in session._release.subject_index.singular
                    and len(group.split()) >= 3
                    and not any(
                        w in group.split()
                        for w in ("유일한", "단독", "한명", "일인", "1인", "혼자")
                    ),
                    "UNCERTAIN_CARDINALITY",
                )
                if r.population and r.population[0] == "ALL":
                    (doc,) = [d for d in session._sources if d.identifier == c.reading.source]
                    events.append(event_proof(text, doc, r))
            if c.publication.event:
                matches = [k for k, v in session.records.items() if c.publication.event in v.masked]
                require(len(matches) == 1, "UNVERIFIED_ROLE_OWNER")
                # Normalize inflection only inside the role parser. Everything
                # downstream, including the digest, sees the original bytes.
                normalized = alignment.register(source_proof.terminal(text))
                (doc,) = [d for d in session._sources if d.identifier == c.reading.source]
                if (
                    normalized != source_proof.terminal(text)
                    and normalized.endswith("있다")
                    or " 공지에 따르면 " in doc.text
                ):
                    (doc,) = [d for d in session._sources if d.identifier == c.reading.source]
                    require(
                        c.reading.binding == disclosure.bind(text, doc)
                        and doc.provenance == "host"
                        and doc.revision
                        and c.publication.citation == doc.text
                        and "에서 확인한 " not in text,
                        "UNBOUND_ROLE",
                    )
                    proof = frames.role(normalized, doc, r, session.hierarchy, session.grammar)
                    events.append(
                        dict(
                            proof,
                            binding=c.reading.binding,
                            revision=doc.revision,
                            relation=("ROLE", proof["role"], proof["group"]),
                        )
                    )
        if any(events):
            require(
                len(events) == 2
                and all(events)
                and pair[0] is not pair[1]
                and pair[0].comparison.reading is not pair[1].comparison.reading,
                "READER_CONFLICT",
            )
            a, b = events
            require(
                a["relation"] == b["relation"] and a["binding"] == b["binding"],
                "MISMATCHED_ACTION",
            )
            # Same source, grade, provenance, atom and full-coverage checks as
            # a verbatim outcome. This path cannot approve by itself.
            result = population.verify_predicates(session, text, base, pair)
            if result["grade"] == "O":
                result["disclosure"]["source_proof"] = a
                session._verified[a["binding"]] = a
            return result
    except (AttributeError, KeyError, IndexError, TypeError, ValueError) as exc:
        return dict(
            base,
            issues=[str(exc) if isinstance(exc, ValueError) else "MISSING_ACTOR"],
            hold_reason="UNVERIFIED_EVIDENCE",
        )
    result = alignment.verify_notice(session, text, base, pair)
    if result.get("issues") in (
        ["NOTICE_CONTENT_CHANGED"],
        ["REFERENCE_CHANGED"],
        ["UNVERIFIED_POPULATION"],
    ):
        try:
            return frames.notice(session, text, base, pair)
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            pass
    return result


def proof(session, lines, docs):
    # Generic membership inference has no security details. Never
    # reconstruct an IT result when a reviewer withheld its attribution.
    if any(
        d and session._verified.get(disclosure.bind(t, d), {}).get("asset") == "IT-04"
        for t, d in zip(lines, docs, strict=True)
    ):
        return None
    return source_proof.prove_membership(session, lines, docs)


def resolve_role(session, lines, docs, a, b):

    # Both proposals are required. This path supplies a missing policy
    # fact only after complete, separately verified role and result proofs.
    if not (a.indirect and b.indirect and a.indirect.asset == b.indirect.asset == "IT-04"):
        return disclosure.resolve_role(session, lines, docs, a, b)
    require(len(lines) == 2 and all(docs), "MISSING_ACCESS_CONTEXT")
    role, result = (
        session._verified[disclosure.bind(lines[n - 1], docs[n - 1])]
        for n in (a.indirect.link, a.indirect.outcome)
    )
    require(
        role["kind"] == "ROLE"
        and result["kind"] == "GROUP"
        and result["asset"] == "IT-04"
        and role["group"] == result["group"]
        and result["quantifier"] == "ALL",
        "UNVERIFIED_ACCESS",
    )
    for x in (a.indirect, b.indirect):
        require(
            x.event == role["role"] and x.cohort == x.qualification == result["group"],
            "UNBOUND_ACCESS",
        )
    access = []
    for text, key in (
        (lines[a.indirect.outcome - 1], "spans"),
        (docs[a.indirect.outcome - 1].text, "source_spans"),
    ):
        start, end = result[key][-1]
        phrase = text[start:end]
        parts = frames.finite(phrase).split()
        require(
            len(parts) >= 3
            and frames.access_action(" ".join(parts[:-1]), parts[-1])
            and (
                source_proof.constraints(phrase)[0]
                or any(
                    w.endswith(("요일", "오전에", "오후에", "밤에", "새벽에")) for w in parts[:-2]
                )
            ),
            "MISSING_ACCESS_TIME",
        )
        access.append(phrase)
    return readings.resolve_indirect(
        lines, docs, session.records, a.indirect, b.indirect, access=tuple(access)
    )


def pinned_child(session, c):
    edge = session.hierarchy.edge(c.reading.source)
    return bool(
        edge
        and edge.child == c.publication.cohort
        and edge.parent.endswith(" " + c.publication.student)
    )
