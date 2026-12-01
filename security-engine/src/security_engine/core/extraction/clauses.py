"""Recover claims from complete, supported Korean clause forms and anchored mentions."""

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from security_engine.core.models import SourceSpan, StatementCertainty, StatementPolarity

from .claims import (
    ATTRIBUTE_WORDS,
    ATTRIBUTION,
    CLAIM_LEXEMES,
    COPULA_ENDS,
    MAX_NAME_WORDS,
    NAME_HEADS,
    NON_AGENT_END,
    NON_DECLARATIVE,
    REFERENCE_NAME,
    TRANSITIVE_STEMS,
    VerifiedClaim,
    _name_token,
    _nominal_head,
    _relation_forms,
    _trimmed_context,
)
from .normalization import AMOUNT, DATE, IP, NUMBER, normalize_literal
from .source import Document, Window, whole_term
from .vocabulary import RELATIONS, VALUE_TYPES, EntityType, Predicate

WS = r"[ \t]+"
CONJUNCTIVE_END = r"(?:지만|고|며|는데|나)"
VERB_CONTINUES = (
    rf"(?:하{CONJUNCTIVE_END}|(?:했|하였)(?:으나|지만|고|으며|는데)|"
    rf"하는{WS}반면|한다{WS}(?:반면|및))"
)
NEGATIVE_END = rf"(?:지만|고|으며|는데|으나|았으나|는{WS}반면|는다{WS}(?:반면|및))"
VERB_NEG_CONTINUES = rf"하지{WS}않{NEGATIVE_END}"
STATIC_CONTINUES = rf"(?:되{CONJUNCTIVE_END}|(?:됐|되었)으나|되는{WS}반면|된다{WS}(?:반면|및))"
STATIC_NEG_CONTINUES = rf"되지{WS}않{NEGATIVE_END}"
COPULA_CONTINUES = rf"(?:이지만|이고|이며|인데|이나|이었으나|였으나|인{WS}반면|이다{WS}(?:반면|및))"
BOUNDARY = re.compile(
    rf"(?:{'|'.join(TRANSITIVE_STEMS.values())})(?:{VERB_CONTINUES}|{VERB_NEG_CONTINUES})(?!\w)"
    rf"|(?:소속|연결)(?:{STATIC_CONTINUES}|{STATIC_NEG_CONTINUES})(?!\w)"
    rf"|{COPULA_CONTINUES}(?!\w)"
)
SEPARATOR = re.compile(r"[ \t]*(?:,[ \t]*)?(?:(?:반면(?:에)?|및)[ \t]+)?[ \t]*")
COMPOUND_SCOPE = re.compile(
    r"(?<!\w)가정(?:하|한|할)|"
    r"(?:인[ \t]+경우|할[ \t]+경우|않는[ \t]+것|[하이]면|"
    r"(?<!\w)(?:만약(?:에)?|만일))(?!\w)"
)
PREDICATE_VALUES = {
    Predicate.BUDGET: AMOUNT,
    Predicate.SCHEDULED_FOR: DATE,
    Predicate.IP_ADDRESS: IP,
    Predicate.IDENTIFIER: r"[A-Za-z0-9가-힣]+(?:[-_][A-Za-z0-9가-힣]+)*?",
    Predicate.EVALUATION: rf"(?:{NUMBER}[ \t]*점|[A-E][+-]?|우수|양호|보통|미흡)",
    Predicate.COLOR: r"[가-힣]{1,16}색",
    Predicate.NUMBER: NUMBER,
}
AGENT_TYPES = {EntityType.DEPARTMENT, EntityType.ORGANIZATION, EntityType.PERSON}
SYSTEM_TYPES = {
    EntityType.INFORMATION_SYSTEM,
    EntityType.DEVICE,
    EntityType.FACILITY,
    EntityType.NETWORK,
}
CASE_END = re.compile(r"(?P<particle>[은는이가을를도의])[ \t]+")
CASE_WORD = re.compile(r"\S+")
SPACE = re.compile(WS)
NON_AFFILIATION = re.compile(
    r"(?<!\w)(?:외부|외주|협력|협업|제휴|상대|경쟁|방문|타사|타기관|공동|고객|"
    r"거래|발주|수주|파견|위탁)(?=\w|[ \t])"
)


@dataclass(frozen=True)
class Clause:
    start: int
    end: int
    body: str
    continues: bool


@dataclass
class Scope:
    claims: set[VerifiedClaim] = field(default_factory=set)
    mentions: dict[SourceSpan, EntityType] = field(default_factory=dict)
    anchors: set[SourceSpan] = field(default_factory=set)
    unresolved: set[SourceSpan] = field(default_factory=set)


@dataclass
class Nominals:
    roles: dict[SourceSpan, EntityType]
    lexical: dict[SourceSpan, EntityType] = field(default_factory=dict)
    owners: dict[SourceSpan, SourceSpan] = field(default_factory=dict)
    references: dict[SourceSpan, str] = field(default_factory=dict)


def _nominals_at(
    document: Document, clause: Clause, start: int, nominals: Nominals
) -> Iterator[tuple[SourceSpan, str, int]]:
    text = document.text
    position = start
    for _ in range(MAX_NAME_WORDS):
        word = CASE_WORD.match(text, position, clause.end)
        if word is None:
            break
        after = SPACE.match(text, word.end(), clause.end)
        if after is None:
            break
        match = CASE_END.match(text, word.end() - 1, clause.end)
        if match and match.start() > start and whole_term(text, start, match.start()):
            end = match.start()
            name = text[start:end]
            span = document.span(start, end)
            reference = REFERENCE_NAME.fullmatch(name)
            head = _nominal_head(name) if _name_token(name) else None
            if reference:
                nominals.references[span] = reference["head"]
                nominals.roles[span] = NAME_HEADS[reference["head"]]
            elif head and span not in nominals.roles:
                nominals.lexical[span] = NAME_HEADS[head]
                nominals.roles[span] = NAME_HEADS[head]
            if span in nominals.roles:
                yield span, match["particle"], match.end()
        position = after.end()


def _phrase_ends(document: Document, clause: Clause, start: int, nominals: Nominals) -> list[int]:
    ends = []
    for span, particle, after in _nominals_at(document, clause, start, nominals):
        if particle != "의":
            ends.append(after)
        elif span not in nominals.references:
            # A single genitive is allowed. Stacked or coordinated genitives have no
            # unique bounded phrase in this grammar.
            for child, child_particle, tail in _nominals_at(document, clause, after, nominals):
                if child_particle != "의" and child not in nominals.references:
                    nominals.owners[child] = span
                    ends.append(tail)
    return ends


def _nominals(document: Document, clause: Clause, nominals: Nominals) -> None:
    for tail in _phrase_ends(document, clause, clause.start, nominals):
        _phrase_ends(document, clause, tail, nominals)


def _clauses(document: Document, context: SourceSpan) -> tuple[Clause, ...]:
    start, body = _trimmed_context(document.text, context)
    parts = []
    cursor = 0
    for match in BOUNDARY.finditer(body):
        end = match.end()
        after = SEPARATOR.match(body, end).end()
        if after == end or after == len(body):
            continue
        parts.append(Clause(start + cursor, start + end, body[cursor:end], True))
        cursor = after
    parts.append(Clause(start + cursor, context.end, body[cursor:], False))
    return tuple(parts)


def _continued_forms(positive: str, negative: str = "") -> tuple:
    forms = [(positive, StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False)]
    if negative:
        forms.append((negative, StatementPolarity.NEGATIVE, StatementCertainty.CERTAIN, False))
    return tuple(forms)


def _relation_match(
    document: Document,
    clause: Clause,
    predicate: Predicate,
    subject: SourceSpan,
    target: SourceSpan,
    shared: SourceSpan | None,
    *,
    subject_owner: SourceSpan | None = None,
    target_owner: SourceSpan | None = None,
    target_first: bool = False,
) -> VerifiedClaim | None:
    text = document.text
    subject_start = (subject_owner or subject).start
    target_start = (target_owner or target).start
    left = text[subject_start : subject.end]
    right = text[target_start : target.end]
    pattern, forms = _relation_forms(
        left,
        right,
        predicate,
        shared_subject=shared == subject,
        shared_target=shared == target,
        target_first=target_first,
    )
    if clause.continues:
        if predicate in TRANSITIVE_STEMS:
            forms = _continued_forms(VERB_CONTINUES, VERB_NEG_CONTINUES)
        else:
            forms = _continued_forms(
                rf"(?:{STATIC_CONTINUES}|{COPULA_CONTINUES})", STATIC_NEG_CONTINUES
            )
    for ending, polarity, certainty, hypothetical in forms:
        match = re.fullmatch(f"{pattern}(?:{ending})", clause.body)
        if match and (
            (shared == subject or clause.start + match.start("subject") == subject_start)
            and (shared == target or clause.start + match.start("target") == target_start)
        ):
            lo, hi = match.span("anchor")
            return VerifiedClaim(
                predicate,
                subject,
                target,
                document.span(clause.start, clause.end),
                polarity,
                certainty,
                hypothetical,
                anchor=document.span(clause.start + lo, clause.start + hi),
                shared_argument=shared,
            )
    return None


def _relation_candidates(
    document: Document,
    clause: Clause,
    nominals: Nominals,
    previous: VerifiedClaim | None,
    compound: bool,
) -> set[VerifiedClaim]:
    present = {
        span: kind
        for span, kind in nominals.roles.items()
        if clause.start <= span.start < span.end <= clause.end
    }
    owners = nominals.owners
    first = {
        span: kind for span, kind in present.items() if owners.get(span, span).start == clause.start
    }
    candidates = set()
    for front in first:
        for rear in present:
            if owners.get(rear, rear).start <= front.end:
                continue
            for target_first, predicates in ((False, RELATIONS), (True, TRANSITIVE_STEMS)):
                subject, target = (rear, front) if target_first else (front, rear)
                if NON_AGENT_END.search(document.text[subject.start : subject.end]):
                    continue
                if subject in nominals.references and target in nominals.references:
                    continue
                for predicate in predicates:
                    extended = (
                        target_first
                        or predicate is Predicate.USES
                        or front in owners
                        or rear in owners
                        or any(
                            len(document.text[span.start : span.end].split()) > 2
                            for span in (front, rear)
                        )
                    )
                    if not compound and not extended:
                        continue
                    match = _relation_match(
                        document,
                        clause,
                        predicate,
                        subject,
                        target,
                        None,
                        subject_owner=owners.get(subject),
                        target_owner=owners.get(target),
                        target_first=target_first,
                    )
                    if match:
                        candidates.add(match)
    if candidates or previous is None or previous.predicate not in RELATIONS:
        return candidates

    for span, kind in first.items():
        if span in owners or span in nominals.references:
            continue
        predicate = previous.predicate
        if predicate in TRANSITIVE_STEMS:
            # A topicalized object must have the established object type. A new
            # agent of the same type can inherit the already established object.
            particle = document.text[span.end : span.end + 1]
            same_as_agent = kind == nominals.roles[previous.subject]
            same_as_object = kind == nominals.roles[previous.target]
            topicalized = particle in ("은", "는", "도")
            if topicalized and same_as_agent and same_as_object:
                continue
            if particle in ("을", "를") or (
                same_as_object
                and kind in SYSTEM_TYPES
                and nominals.roles[previous.subject] in AGENT_TYPES
                and topicalized
            ):
                # Explicit accusative licenses a shared subject across different
                # transitive predicates. Topic marking alone keeps the earlier verb.
                stems = TRANSITIVE_STEMS if particle in ("을", "를") else (predicate,)
                for stem in stems:
                    match = _relation_match(
                        document, clause, stem, previous.subject, span, previous.subject
                    )
                    if match:
                        candidates.add(match)
            if same_as_agent and kind in AGENT_TYPES:
                if NON_AGENT_END.search(document.text[span.start : span.end]):
                    continue
                match = _relation_match(
                    document, clause, predicate, span, previous.target, previous.target
                )
                if match:
                    candidates.add(match)
        else:
            match = _relation_match(
                document, clause, predicate, previous.subject, span, previous.subject
            )
            if match:
                candidates.add(match)
    return candidates


def _attribute_candidates(
    document: Document,
    clause: Clause,
    roles: dict[SourceSpan, EntityType],
    previous: VerifiedClaim | None,
) -> set[VerifiedClaim]:
    subjects = [(span, False) for span in roles if span.start == clause.start]
    if previous is not None and previous.value is not None:
        subjects.append((previous.subject, True))
    candidates = set()
    for subject, shared in subjects:
        owner = document.text[subject.start : subject.end]
        if NON_AGENT_END.search(owner):
            continue
        prefix = "" if shared else rf"{re.escape(owner)}의{WS}"
        for predicate, values in PREDICATE_VALUES.items():
            label = ATTRIBUTE_WORDS[predicate]
            pattern = rf"{prefix}(?P<anchor>{label})(?:은|는|도){WS}(?P<target>{values})"
            forms = _continued_forms(COPULA_CONTINUES) if clause.continues else COPULA_ENDS
            for ending, polarity, certainty, hypothetical in forms:
                match = re.fullmatch(f"{pattern}(?:{ending})", clause.body)
                if not match:
                    continue
                target = match["target"]
                value = normalize_literal(predicate, target)
                if value is None or (
                    predicate is Predicate.IDENTIFIER
                    and not any(char.isdecimal() for char in target)
                ):
                    continue
                lo, hi = match.span("target")
                anchor_lo, anchor_hi = match.span("anchor")
                candidates.add(
                    VerifiedClaim(
                        predicate,
                        subject,
                        document.span(clause.start + lo, clause.start + hi),
                        document.span(clause.start, clause.end),
                        polarity,
                        certainty,
                        hypothetical,
                        value,
                        document.span(clause.start + anchor_lo, clause.start + anchor_hi),
                        subject if shared else None,
                    )
                )
    return candidates


def _link_reference(
    document: Document,
    candidate: VerifiedClaim,
    earlier: list[VerifiedClaim],
    nominals: Nominals,
) -> tuple[VerifiedClaim | None, SourceSpan | None]:
    references = {candidate.subject, candidate.target} & nominals.references.keys()
    if not references:
        return candidate, None
    reference = next(iter(references))
    head = nominals.references[reference]
    expected_type = NAME_HEADS[head]
    earlier_arguments = {
        span
        for claim in earlier
        for span in (
            claim.subject,
            claim.target,
            nominals.owners.get(claim.subject),
            nominals.owners.get(claim.target),
        )
        if span is not None
        and span in nominals.roles
        and span not in nominals.references
        and span.end <= reference.start
    }
    antecedents = {
        span
        for span in earlier_arguments
        if nominals.roles[span] == expected_type
        or NAME_HEADS.get(_nominal_head(document.text[span.start : span.end])) == expected_type
    }
    if len(antecedents) != 1 or candidate.shared_argument is not None:
        return None, reference
    antecedent = next(iter(antecedents))
    if nominals.roles[antecedent] != expected_type or not document.text[
        antecedent.start : antecedent.end
    ].endswith(head):
        return None, reference
    return (
        replace(
            candidate,
            subject=antecedent if reference == candidate.subject else candidate.subject,
            target=antecedent if reference == candidate.target else candidate.target,
            shared_argument=antecedent,
            reference=reference,
        ),
        None,
    )


def _membership(
    document: Document, candidate: VerifiedClaim, child: SourceSpan, nominals: Nominals
) -> VerifiedClaim | None:
    owner = nominals.owners[child]
    child_name = document.text[child.start : child.end]
    if (
        candidate.polarity is not StatementPolarity.POSITIVE
        or candidate.certainty is not StatementCertainty.CERTAIN
        or candidate.is_hypothetical
        or NON_AFFILIATION.search(child_name)
        or _nominal_head(child_name) not in ("전공", "학과", "부서", "팀", "센터")
        or _nominal_head(document.text[owner.start : owner.end])
        not in ("대학교", "대학", "기관", "조직")
        or nominals.roles.get(child) is not EntityType.DEPARTMENT
        or nominals.roles.get(owner) is not EntityType.ORGANIZATION
    ):
        return None
    return VerifiedClaim(
        Predicate.MEMBER_OF,
        child,
        owner,
        candidate.evidence,
        StatementPolarity.POSITIVE,
        StatementCertainty.CERTAIN,
        False,
        anchor=document.span(owner.end, owner.end + 1),
    )


def recoverable_claims(
    document: Document, window: Window, mention_types: dict[SourceSpan, set[EntityType]]
) -> Scope:
    """Require every clause in a coordinated context to parse before sharing arguments."""
    contexts = defaultdict(dict)
    for span, kinds in mention_types.items():
        if len(kinds) != 1:
            continue
        kind = next(iter(kinds))
        if kind in VALUE_TYPES or not _name_token(document.text[span.start : span.end]):
            continue
        context = document.context(span.start)
        if window.start <= context.start and context.end <= window.end:
            contexts[context][span] = kind
    for match in CLAIM_LEXEMES.finditer(document.text, window.start, window.end):
        context = document.context(match.start())
        if window.start <= context.start and context.end <= window.end:
            contexts[context]

    found = Scope()
    for context, roles in contexts.items():
        full = document.text[context.start : context.end]
        if (
            document.blocked(context.start, context.end)
            or NON_DECLARATIVE.search(full)
            or ATTRIBUTION.search(full)
        ):
            continue
        clauses = _clauses(document, context)
        compound = len(clauses) > 1
        if compound and COMPOUND_SCOPE.search(full):
            continue
        nominals = Nominals(roles)
        for clause in clauses:
            _nominals(document, clause, nominals)
        for span in mention_types:
            if span in nominals.lexical:
                # An explicit type conflict is handled by the original mention
                # validator. Source recovery cannot silently choose between labels.
                del nominals.lexical[span]
                del roles[span]
        nominals.owners = {
            span: owner
            for span, owner in nominals.owners.items()
            if span in roles and owner in roles
        }
        matched = []
        previous = None
        unresolved = set()
        context_mentions = {}
        context_anchors = set()
        context_claims = set()
        for clause in clauses:
            attribute_roles = {
                span: kind
                for span, kind in roles.items()
                if span not in nominals.references
                and (
                    span not in nominals.lexical
                    or compound
                    or len(document.text[span.start : span.end].split()) > 2
                )
            }
            candidates = _attribute_candidates(document, clause, attribute_roles, previous)
            candidates.update(_relation_candidates(document, clause, nominals, previous, compound))
            if len(candidates) != 1:
                break
            candidate = next(iter(candidates))
            # A final modal can apply to the preceding coordinated clauses.
            if compound and (
                candidate.certainty is not StatementCertainty.CERTAIN or candidate.is_hypothetical
            ):
                break
            if not compound:
                # Preserve the original source context, including leading document markers.
                candidate = replace(candidate, evidence=context)
            linked, gap = _link_reference(document, candidate, matched, nominals)
            matched.append(candidate)
            previous = linked
            if gap:
                unresolved.add(gap)
            if linked is not None:
                context_claims.add(linked)
            for argument in (candidate.subject, candidate.target):
                if argument in roles and argument not in nominals.references:
                    context_anchors.add(argument)
                if argument in nominals.lexical:
                    context_mentions[argument] = nominals.lexical[argument]
                if argument not in nominals.owners:
                    continue
                owner = nominals.owners[argument]
                context_anchors.add(owner)
                if owner in nominals.lexical:
                    context_mentions[owner] = nominals.lexical[owner]
                if linked is not None:
                    affiliation = _membership(document, candidate, argument, nominals)
                    if affiliation is not None:
                        context_claims.add(affiliation)
        if len(matched) == len(clauses):
            found.claims.update(context_claims)
            found.mentions.update(context_mentions)
            found.anchors.update(context_anchors)
            found.unresolved.update(unresolved)
    return found
