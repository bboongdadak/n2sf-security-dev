"""Recover claims from complete, supported Korean clause forms and anchored mentions."""

import re
from collections import defaultdict
from dataclasses import dataclass, replace

from security_engine.core.models import SourceSpan, StatementCertainty, StatementPolarity

from .claims import (
    ATTRIBUTE_WORDS,
    ATTRIBUTION,
    COPULA_ENDS,
    NON_AGENT_END,
    NON_DECLARATIVE,
    VerifiedClaim,
    _name_token,
    _relation_forms,
    _trimmed_context,
)
from .normalization import AMOUNT, DATE, IP, NUMBER, normalize_literal
from .source import Document, Window
from .vocabulary import RELATIONS, VALUE_TYPES, EntityType, Predicate

WS = r"[ \t]+"
CONJUNCTIVE_END = r"(?:지만|고|며|는데|나)"
VERB_CONTINUES = rf"(?:하{CONJUNCTIVE_END}|(?:했|하였)으나|하는{WS}반면|한다{WS}(?:반면|및))"
NEGATIVE_END = rf"(?:지만|고|으며|는데|으나|았으나|는{WS}반면|는다{WS}(?:반면|및))"
VERB_NEG_CONTINUES = rf"하지{WS}않{NEGATIVE_END}"
STATIC_CONTINUES = rf"(?:되{CONJUNCTIVE_END}|(?:됐|되었)으나|되는{WS}반면|된다{WS}(?:반면|및))"
STATIC_NEG_CONTINUES = rf"되지{WS}않{NEGATIVE_END}"
COPULA_CONTINUES = rf"(?:이지만|이고|이며|인데|이나|이었으나|였으나|인{WS}반면|이다{WS}(?:반면|및))"
BOUNDARY = re.compile(
    rf"(?:운영|담당)(?:{VERB_CONTINUES}|{VERB_NEG_CONTINUES})(?!\w)"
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


@dataclass(frozen=True)
class Clause:
    start: int
    end: int
    body: str
    continues: bool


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
) -> VerifiedClaim | None:
    text = document.text
    left, right = (text[span.start : span.end] for span in (subject, target))
    pattern, forms = _relation_forms(
        left, right, predicate, shared_subject=shared == subject, shared_target=shared == target
    )
    if clause.continues:
        if predicate in (Predicate.OPERATES, Predicate.RESPONSIBLE_FOR):
            forms = _continued_forms(VERB_CONTINUES, VERB_NEG_CONTINUES)
        else:
            forms = _continued_forms(
                rf"(?:{STATIC_CONTINUES}|{COPULA_CONTINUES})", STATIC_NEG_CONTINUES
            )
    for ending, polarity, certainty, hypothetical in forms:
        match = re.fullmatch(f"{pattern}(?:{ending})", clause.body)
        if match and (
            (shared == subject or clause.start + match.start("subject") == subject.start)
            and (shared == target or clause.start + match.start("target") == target.start)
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
    roles: dict[SourceSpan, EntityType],
    previous: VerifiedClaim | None,
) -> set[VerifiedClaim]:
    present = {
        span: kind for span, kind in roles.items() if clause.start <= span.start < clause.end
    }
    first = {span: kind for span, kind in present.items() if span.start == clause.start}
    candidates = set()
    for subject in first:
        if NON_AGENT_END.search(document.text[subject.start : subject.end]):
            continue
        for target in present:
            if target.start <= subject.end:
                continue
            for predicate in RELATIONS:
                match = _relation_match(document, clause, predicate, subject, target, None)
                if match:
                    candidates.add(match)
    if candidates or previous is None or previous.predicate not in RELATIONS:
        return candidates

    for span, kind in first.items():
        predicate = previous.predicate
        if predicate in (Predicate.OPERATES, Predicate.RESPONSIBLE_FOR):
            # A topicalized object must have the established object type. A new
            # agent of the same type can inherit the already established object.
            particle = document.text[span.end : span.end + 1]
            same_as_agent = kind == roles[previous.subject]
            same_as_object = kind == roles[previous.target]
            topicalized = particle in ("은", "는", "도")
            if topicalized and same_as_agent and same_as_object:
                continue
            if particle in ("을", "를") or (
                same_as_object
                and kind in SYSTEM_TYPES
                and roles[previous.subject] in AGENT_TYPES
                and topicalized
            ):
                match = _relation_match(
                    document, clause, predicate, previous.subject, span, previous.subject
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


def recoverable_claims(
    document: Document, window: Window, mention_types: dict[SourceSpan, set[EntityType]]
) -> set[VerifiedClaim]:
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

    found = set()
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
        matched = []
        for clause in clauses:
            previous = matched[-1] if matched else None
            candidates = _attribute_candidates(document, clause, roles, previous)
            if compound:
                candidates.update(_relation_candidates(document, clause, roles, previous))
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
            matched.append(candidate)
        if len(matched) == len(clauses):
            found.update(matched)
    return found
