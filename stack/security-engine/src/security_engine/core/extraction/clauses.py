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
    CONDITIONAL_CONTEXT_WORDS,
    COPULA_ENDS,
    MAX_NAME_WORDS,
    NAME_HEADS,
    NON_AGENT_END,
    NON_DECLARATIVE,
    PHONETIC_IP_ADDRESS,
    REFERENCE_NAME,
    STATE_ENDS,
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
NAMED_SYSTEM_IP_LABEL = rf"(?:{ATTRIBUTE_WORDS[Predicate.IP_ADDRESS]}|{PHONETIC_IP_ADDRESS})"
UNMARKED_IP_OWNER = re.compile(
    rf"(?P<owner>\S+(?:{WS}\S+)?){WS}{NAMED_SYSTEM_IP_LABEL}(?:은|는|도){WS}"
)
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
OPERATIONAL_DEPARTMENTS = ("운영부", "관리부", "지원부", "보호부")
OPERATION_ARGUMENTS = re.compile(
    rf"(?P<subject>\S+?)(?:은|는|이|가){WS}(?P<target>.+?)(?:을|를){WS}운영"
)
# A spaced department name is admitted only for an explicit single coded system.
CODED_OPERATION = re.compile(
    rf"(?P<subject>\S+{WS}(?P<head>{'|'.join(OPERATIONAL_DEPARTMENTS)}))(?:은|는|이|가){WS}"
    rf"(?P<target>[A-Z][A-Z0-9]{{1,11}}-[0-9]{{2,12}}{WS}(?:정보시스템|시스템))"
    rf"(?:을|를){WS}운영(?:한다|합니다)"
)
MAINTENANCE = rf"(?:(?:정기|수시|예방|연례|분기별){WS})?(?:점검|정비)"
MAINTENANCE_SCHEDULE = re.compile(rf"{MAINTENANCE}{WS}(?:일정|예정[ \t]?일)")
UNMARKED_MAINTENANCE_OWNER = re.compile(
    rf"(?P<owner>\S+){WS}{MAINTENANCE_SCHEDULE.pattern}(?:은|는|도){WS}"
)
OPAQUE_TASK = rf"{MAINTENANCE}{WS}(?:업무|작업)"
RESPONSIBILITY_END = rf"담당(?:{STATE_ENDS[0][0]})"
TASK_CLAUSES = (
    re.compile(rf"{OPAQUE_TASK}(?:은|는){WS}(?P<agent>.+?)(?:이|가){WS}{RESPONSIBILITY_END}"),
    re.compile(rf"(?P<agent>.+?)(?:은|는|이|가){WS}{OPAQUE_TASK}(?:을|를){WS}{RESPONSIBILITY_END}"),
)
NON_INDIVIDUAL = frozenset(
    "양 양쪽 양측 쌍방 각 각자 개별 모든 복수 다수 여러 여럿 몇 수많은 일련 "
    "한 두 세 네 두세 한두 서너 두어 둘 셋 넷 다섯 여섯 일곱 여덟 아홉 열".split()
)
DEPENDENT_NAMES = frozenset(
    (
        "그 이 저 해당 동일 같은 이쪽 그쪽 저쪽 본 상기 전술 이전 후속 "
        "기존 신규 나머지 이하 관련 대상 미확인 정체불명"
    ).split()
)
UNRESOLVED_ROLE_QUALIFIERS = frozenset(
    (
        "각각",
        "일부",
        "어떤",
        "어느",
        "임의",
        "다른",
        "이런",
        "그런",
        "저런",
        "아무",
        "아무런",
        "불특정",
        "특정",
        "미지정",
        "미상",
        "내부",
        "외부",
    )
)
COORDINATED_IP_OWNER = re.compile(r"시스템[-_]")
COUNT_CLASSIFIER = re.compile(
    r"(?:"
    r"(?:\d+(?:[ \t]*[-~–][ \t]*\d+)?|[영일이삼사오육칠팔구십백천만]+|"
    r"수[십백천만]|(?:열|스무|서른)?"
    r"(?:한|두|세|네|다섯|여섯|일곱|여덟|아홉)|여러|몇|수|두세|한두|서너|두어)"
    r"[ \t]*여?[ \t]*(?:개|가지|종류|곳|대|종|건|명|팀|부서)"
    r"(?:[ \t]*(?:여|가량|정도|남짓|이상|이하|초과|미만))?"
    r"|\d+[ \t]*여|수[십백천만]"
    r")\Z"
)
CONTEXT_WORDS = frozenset(
    (
        "일단",
        "우선",
        "먼저",
        "다만",
        "혹시",
        "물론",
        "특히",
        "사실",
        "원래",
        "일반적으로",
        "통상",
        "보통",
        "원칙적으로",
        "참고로",
        "실제로",
        "아마",
        "아마도",
        "이번",
        "올해",
        "내년",
        "매년",
        "금일",
        "익일",
        "필요시",
        "가능시",
        "그렇다면",
        "만일",
        "만일에",
        "설령",
        "대략",
        "대체로",
        "약",
        "정확히",
        "사전에",
        "여기서",
        "반드시",
        "꼭",
        "늘",
        "항상",
        "가끔",
        "자주",
        "간혹",
        "대개",
        "그저",
        "이미",
        "아직",
        "시",
        "전",
        "후",
    )
)
CLAUSE_MODIFIER = re.compile(
    r"(?:면|거든|거나|도록|라도|라서|어서|니까|고서|면서|다가|[아어][야도]|[인는한건]지|"
    rf"(?:{'|'.join(CONDITIONAL_CONTEXT_WORDS)})시)\Z"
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
    unverified: set[SourceSpan] = field(default_factory=set)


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


def _strict_recovery_name(name: str, *, extra_head: str | None = None) -> bool:
    """Exclude clause prefixes and coordinated or collective arguments in new proofs."""
    words = name.split()
    if (
        len(words) > 2
        or any(separator in name for separator in "·ㆍ")
        or not _name_token(name, extra_head=extra_head)
    ):
        return False
    head = (
        extra_head
        or _nominal_head(name)
        or next((item for item in OPERATIONAL_DEPARTMENTS if name.endswith(item)), None)
    )
    qualifier = name.removesuffix(head).strip() if head else ""
    return (
        bool(qualifier)
        and qualifier not in CONTEXT_WORDS
        and qualifier not in NON_INDIVIDUAL
        and qualifier not in DEPENDENT_NAMES
        and not qualifier.isdecimal()
        and not COUNT_CLASSIFIER.fullmatch(qualifier)
        and not CLAUSE_MODIFIER.search(qualifier)
    )


def _named_ip_owner(name: str) -> bool:
    head = _nominal_head(name)
    if head is None or NAME_HEADS[head] is not EntityType.INFORMATION_SYSTEM:
        return False
    qualifier = name.removesuffix(head).strip()
    return (
        _strict_recovery_name(name)
        and qualifier not in UNRESOLVED_ROLE_QUALIFIERS
        and not COORDINATED_IP_OWNER.search(qualifier)
    )


def _add_unmarked_ip_owner(document: Document, clause: Clause, nominals: Nominals) -> None:
    match = UNMARKED_IP_OWNER.match(clause.body)
    if match and _named_ip_owner(match["owner"]):
        start, end = match.span("owner")
        span = document.span(clause.start + start, clause.start + end)
        if span not in nominals.roles:
            nominals.roles[span] = EntityType.INFORMATION_SYSTEM
            nominals.lexical[span] = EntityType.INFORMATION_SYSTEM


def _add_unmarked_maintenance_owner(document: Document, clause: Clause, nominals: Nominals) -> None:
    # A single explicitly named information system followed by a maintenance
    # schedule label can omit the genitive particle in Korean. Do not infer
    # an owner from a generic or coordinated system description.
    match = UNMARKED_MAINTENANCE_OWNER.match(clause.body)
    if match and _named_ip_owner(match["owner"]):
        start, end = match.span("owner")
        span = document.span(clause.start + start, clause.start + end)
        if span not in nominals.roles:
            nominals.roles[span] = EntityType.INFORMATION_SYSTEM
            nominals.lexical[span] = EntityType.INFORMATION_SYSTEM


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


def _explicit_operation(
    document: Document,
    clause: Clause,
    context: SourceSpan,
    offered: dict[SourceSpan, set[EntityType]],
    scope: Scope,
) -> None:
    """Recover named operational roles without extending the shared nominal inventory."""
    match = OPERATION_ARGUMENTS.match(clause.body)
    extra_head = None
    if not match:
        match = CODED_OPERATION.fullmatch(clause.body)
        if not match:
            return
        extra_head = match["head"]
    subject_name, target_name = match.group("subject", "target")
    if (
        not subject_name.endswith(OPERATIONAL_DEPARTMENTS)
        or NAME_HEADS.get(_nominal_head(target_name)) is not EntityType.INFORMATION_SYSTEM
        or not _strict_recovery_name(subject_name, extra_head=extra_head)
        or (
            extra_head is not None
            and subject_name.removesuffix(extra_head).strip() in UNRESOLVED_ROLE_QUALIFIERS
        )
        or not _strict_recovery_name(target_name)
    ):
        return
    subject = document.span(
        clause.start + match.start("subject"), clause.start + match.end("subject")
    )
    target = document.span(clause.start + match.start("target"), clause.start + match.end("target"))
    kinds = {subject: EntityType.DEPARTMENT, target: EntityType.INFORMATION_SYSTEM}
    if any(span in offered and offered[span] != {kind} for span, kind in kinds.items()):
        return
    claim = _relation_match(document, clause, Predicate.OPERATES, subject, target, None)
    if claim is None:
        return
    scope.claims.add(replace(claim, evidence=context))
    scope.anchors.update(kinds)
    scope.mentions.update((span, kind) for span, kind in kinds.items() if span not in offered)


def _relation_candidates(
    document: Document,
    clause: Clause,
    nominals: Nominals,
    previous: VerifiedClaim | None,
    compound: bool,
    explicit_recovery: bool,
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
                        responsibility = (
                            explicit_recovery
                            and predicate is Predicate.RESPONSIBLE_FOR
                            and nominals.roles[subject]
                            in {EntityType.DEPARTMENT, EntityType.ORGANIZATION}
                            and nominals.roles[target] is EntityType.PROJECT
                            and all(
                                span not in nominals.lexical
                                and span not in nominals.references
                                and span not in owners
                                and _strict_recovery_name(document.text[span.start : span.end])
                                and NAME_HEADS.get(
                                    _nominal_head(document.text[span.start : span.end])
                                )
                                is nominals.roles[span]
                                for span in (subject, target)
                            )
                        )
                        if not responsibility:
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
    nominals: Nominals,
    previous: VerifiedClaim | None,
    compound: bool,
    explicit_recovery: bool,
) -> set[VerifiedClaim]:
    roles = nominals.roles
    subjects = [
        (span, False)
        for span in roles
        if span.start == clause.start and span not in nominals.references
    ]
    if previous is not None and previous.value is not None:
        subjects.append((previous.subject, True))
    candidates = set()
    for subject, shared in subjects:
        owner = document.text[subject.start : subject.end]
        if NON_AGENT_END.search(owner):
            continue
        prefix = "" if shared else rf"{re.escape(owner)}의{WS}"
        # An explicitly asserted maintenance plan is a schedule, not proof
        # that the future operation actually happened. Require a full clause,
        # named system, absolute date, and affirmative plan wording.
        if (explicit_recovery and not compound and not shared
                and roles[subject] is EntityType.INFORMATION_SYSTEM
                and _strict_recovery_name(owner)):
            planned = re.fullmatch(
                rf"{re.escape(owner)}(?:은|는|이|가){WS}(?P<target>{DATE})에{WS}"
                rf"(?P<anchor>{MAINTENANCE})할{WS}예정(?:이다|입니다)", clause.body)
            if planned and (value := normalize_literal(Predicate.SCHEDULED_FOR, planned["target"])):
                lo, hi = planned.span("target")
                a, b = planned.span("anchor")
                candidates.add(VerifiedClaim(
                    Predicate.SCHEDULED_FOR, subject,
                    document.span(clause.start + lo, clause.start + hi),
                    document.span(clause.start, clause.end),
                    StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False, value,
                    document.span(clause.start + a, clause.start + b)))
        for predicate, values in PREDICATE_VALUES.items():
            maintenance = (
                explicit_recovery
                and not shared
                and predicate is Predicate.SCHEDULED_FOR
                and roles[subject] in SYSTEM_TYPES | {EntityType.PROJECT}
                and NAME_HEADS.get(_nominal_head(owner)) is roles[subject]
                and _strict_recovery_name(owner)
            )
            standard_attribute = (
                shared or subject not in nominals.lexical or compound or len(owner.split()) > 2
            )
            named_system_ip = (
                explicit_recovery
                and not compound
                and not shared
                and predicate is Predicate.IP_ADDRESS
                and roles[subject] is EntityType.INFORMATION_SYSTEM
                and _named_ip_owner(owner)
            )
            standard_attribute = standard_attribute or named_system_ip
            if not (standard_attribute or maintenance):
                continue
            label = (
                ATTRIBUTE_WORDS[predicate] if standard_attribute else MAINTENANCE_SCHEDULE.pattern
            )
            if standard_attribute and maintenance:
                label = rf"(?:{label}|{MAINTENANCE_SCHEDULE.pattern})"
            attribute_prefix = prefix
            suffix_spacing = ""
            if (
                maintenance
                and not compound
                and roles[subject] is EntityType.INFORMATION_SYSTEM
                and _named_ip_owner(owner)
                and re.match(rf"{re.escape(owner)}{WS}{MAINTENANCE_SCHEDULE.pattern}(?:은|는|도){WS}", clause.body)
            ):
                # Only the explicit maintenance-label grammar permits omission.
                attribute_prefix = rf"{re.escape(owner)}{WS}"
                label = MAINTENANCE_SCHEDULE.pattern
            if named_system_ip:
                label = NAMED_SYSTEM_IP_LABEL
                attribute_prefix = rf"{re.escape(owner)}의?{WS}"
                suffix_spacing = r"[ \t]*"
            pattern = (
                rf"{attribute_prefix}(?P<anchor>{label})(?:은|는|도){WS}"
                rf"(?P<target>{values}){suffix_spacing}"
            )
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


def _opaque_task_agent(
    document: Document,
    left: Clause,
    right: Clause,
    previous: VerifiedClaim | None,
    roles: dict[SourceSpan, EntityType],
) -> tuple[SourceSpan, EntityType] | None:
    # This tail proves a coordinated, independent proposition is complete. Its
    # task is outside the supported types, so it cannot authorize a relation.
    if (
        previous is None
        or previous.predicate is not Predicate.SCHEDULED_FOR
        or previous.subject.start != left.start
        or not left.body.endswith(("이며", "이고"))
        or not re.fullmatch(r"[ \t]*,[ \t]+", document.text[left.end : right.start])
    ):
        return None
    owner = document.text[previous.subject.start : previous.subject.end]
    kind = NAME_HEADS.get(_nominal_head(owner))
    if kind not in SYSTEM_TYPES | {EntityType.PROJECT} or (
        roles.get(previous.subject) is not kind or not _strict_recovery_name(owner)
    ):
        return None
    for pattern in TASK_CLAUSES:
        match = pattern.fullmatch(right.body)
        if not match:
            continue
        name = match["agent"]
        head = _nominal_head(name)
        kind = NAME_HEADS.get(head)
        if (
            kind in AGENT_TYPES
            and name != head
            and _strict_recovery_name(name)
            and not NON_AGENT_END.search(name)
        ):
            start, end = match.span("agent")
            return document.span(right.start + start, right.start + end), kind
    return None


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
    document: Document,
    window: Window,
    mention_types: dict[SourceSpan, set[EntityType]],
    *,
    scoped_schedule: bool = True,
    explicit_recovery: bool = True,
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
        if explicit_recovery and not compound:
            _explicit_operation(document, clauses[0], context, mention_types, found)
        nominals = Nominals(roles)
        for clause in clauses:
            _nominals(document, clause, nominals)
        if explicit_recovery and not compound:
            _add_unmarked_ip_owner(document, clauses[0], nominals)
            _add_unmarked_maintenance_owner(document, clauses[0], nominals)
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
        unverified_tail = None
        for clause in clauses:
            candidates = _attribute_candidates(
                document, clause, nominals, previous, compound, explicit_recovery
            )
            candidates.update(
                _relation_candidates(
                    document, clause, nominals, previous, compound, explicit_recovery
                )
            )
            if len(candidates) != 1:
                if (
                    scoped_schedule
                    and not candidates
                    and len(clauses) == 2
                    and clause is clauses[1]
                ):
                    agent = _opaque_task_agent(document, clauses[0], clause, previous, roles)
                    if agent is not None:
                        span, kind = agent
                        if span not in mention_types:
                            context_mentions[span] = kind
                        context_anchors.add(span)
                        unverified_tail = document.span(clause.start, clause.end)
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
                if linked.predicate is Predicate.SCHEDULED_FOR and linked.anchor is not None:
                    anchor = document.text[linked.anchor.start : linked.anchor.end]
                    if MAINTENANCE_SCHEDULE.fullmatch(anchor):
                        context_mentions[linked.target] = EntityType.DATE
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
        if len(matched) == len(clauses) or unverified_tail is not None:
            found.claims.update(context_claims)
            found.mentions.update(context_mentions)
            found.anchors.update(context_anchors)
            found.unresolved.update(unresolved)
            if unverified_tail is not None:
                found.unverified.add(unverified_tail)
    return found
