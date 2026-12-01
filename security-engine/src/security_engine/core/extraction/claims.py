"""Verify a narrow set of explicit Korean claim forms against the original context."""

import re
import unicodedata
from dataclasses import dataclass

from security_engine.core.models import SourceSpan, StatementCertainty, StatementPolarity

from .normalization import normalize_literal
from .raw import RawAttribute, RawClaim, RawRelation
from .source import SUBJECT_PARTICLES, Document, Window, trusted_offsets
from .vocabulary import RELATIONS, Predicate, normalize_predicate

# Required case particles, fixed predicates and a fully consumed scoped ending
# are independent of the model's polarity and certainty fields.
SUBJECT = "(?:" + "|".join(SUBJECT_PARTICLES) + ")"
TRANSITIVE = r"(?:을|를)"
STATE_ENDS = (
    (r"한다|합니다", StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False),
    (
        r"하지[ \t]+(?:않는다|않습니다)",
        StatementPolarity.NEGATIVE,
        StatementCertainty.CERTAIN,
        False,
    ),
    (
        r"한다고[ \t]+가정(?:한다|하자)",
        StatementPolarity.POSITIVE,
        StatementCertainty.CERTAIN,
        True,
    ),
    (
        r"하지[ \t]+않는다고[ \t]+가정(?:한다|하자)",
        StatementPolarity.NEGATIVE,
        StatementCertainty.CERTAIN,
        True,
    ),
    (
        r"할[ \t]+(?:가능성이[ \t]+있다|수도[ \t]+있다)",
        StatementPolarity.POSITIVE,
        StatementCertainty.UNCERTAIN,
        False,
    ),
    (
        r"하는지(?:는)?[ \t]+(?:알[ \t]+수[ \t]+없다|확인되지[ \t]+않았다)",
        StatementPolarity.POSITIVE,
        StatementCertainty.UNKNOWN,
        False,
    ),
)
COPULA_ENDS = (
    (r"이다|입니다", StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False),
    (
        r"(?:이|가|은|는)[ \t]+아니다",
        StatementPolarity.NEGATIVE,
        StatementCertainty.CERTAIN,
        False,
    ),
    (
        r"(?:이)?라고[ \t]+가정(?:한다|하자)",
        StatementPolarity.POSITIVE,
        StatementCertainty.CERTAIN,
        True,
    ),
    (
        r"일[ \t]+가능성이[ \t]+있다",
        StatementPolarity.POSITIVE,
        StatementCertainty.UNCERTAIN,
        False,
    ),
)
STATIC_RELATIONS = {
    Predicate.MEMBER_OF: (
        r"(?:에|의)[ \t]+소속",
        "소속",
    ),
    Predicate.CONNECTED_TO: (
        r"(?:에|와|과)[ \t]+연결",
        "연결",
    ),
}
ATTRIBUTE_WORDS = {
    Predicate.IDENTIFIER: r"식별[ \t]?(?:코드|번호|자)|업무[ \t]?코드|코드",
    Predicate.BUDGET: r"예산(?:액)?",
    Predicate.EVALUATION: r"평가(?:[ \t]?(?:등급|결과|점수))?",
    Predicate.SCHEDULED_FOR: r"(?:예정[ \t]?일|일정|날짜|기한|마감일)",
    Predicate.IP_ADDRESS: r"(?i:IP)[ \t]?(?:주소)?",
    Predicate.COLOR: r"색상",
    Predicate.NUMBER: r"(?:수치|수량|개수|숫자)",
}
CLAIM_LEXEMES = re.compile(
    r"(?:운영|담당)(?:하|한|할|함)|"
    r"(?:소속|연결)(?:되|된|될|돼|하|한|할|함|이다|이[ \t]+아니)|(?:금액|"
    + "|".join(ATTRIBUTE_WORDS.values())
    + r")(?:은|는|도)(?=[ \t]+)"
)
NON_DECLARATIVE = re.compile(r"[?？]$")
ATTRIBUTION = re.compile(r"""(?:[“”‘’"'「」『』]|말하기를|주장하기를|보고에[ \t]+따르면)""")
NON_AGENT_END = re.compile(
    r"(?:에게서|한테서|에서|에게|한테|부터|으로|로|에)"
    r"(?:만|까지|조차|마저|도|부터|뿐|이라도|라도|이나|나|든지)*\Z"
)
NAME_HEAD = re.compile(
    r"(?:부서|팀|센터|기관|사업|프로젝트|정보시스템|시스템|장치|망|네트워크|시설)\Z"
)
NON_NAME_PARTICLE = re.compile(r"(?:에서|으로|에게|한테|[의이가을를은는])\Z")


@dataclass(frozen=True)
class VerifiedClaim:
    predicate: Predicate
    subject: SourceSpan
    target: SourceSpan
    evidence: SourceSpan
    polarity: StatementPolarity
    certainty: StatementCertainty
    is_hypothetical: bool
    value: str | int | None = None
    anchor: SourceSpan | None = None
    shared_argument: SourceSpan | None = None

    @property
    def source_spans(self) -> tuple[SourceSpan, ...]:
        if self.shared_argument is None:
            return (self.evidence,)
        return self.shared_argument, self.evidence


def _trimmed_context(text: str, context: SourceSpan) -> tuple[int, str]:
    start = context.start
    # Allow leading emoji/document markers. Quotes, brackets, and words retain scope.
    while start < context.end:
        char = text[start]
        if not (char in "\ufe0f\u200d" or unicodedata.category(char) == "So" or char.isspace()):
            break
        start += 1
    return start, text[start : context.end].rstrip(".!。！").rstrip()


def _relation_forms(
    subject: str,
    target: str,
    predicate: Predicate,
    *,
    shared_subject: bool = False,
    shared_target: bool = False,
) -> tuple[str, tuple]:
    subject_particle = rf"(?:{SUBJECT}|도)" if shared_target else SUBJECT
    subject_term = (
        "" if shared_subject else rf"(?P<subject>{re.escape(subject)}){subject_particle}[ \t]+"
    )
    target_term = "" if shared_target else rf"(?P<target>{re.escape(target)})"
    terms = subject_term + target_term
    if predicate in (Predicate.OPERATES, Predicate.RESPONSIBLE_FOR):
        stem = "운영" if predicate is Predicate.OPERATES else "담당"
        target_particle = r"(?:을|를|은|는|도)" if shared_subject else TRANSITIVE
        separator = "" if shared_target else target_particle + r"[ \t]+"
        return terms + separator + f"(?P<anchor>{stem})", STATE_ENDS
    particles_and_stem, stem = STATIC_RELATIONS[predicate]
    forms = (
        (
            r"된다|되어[ \t]+있다|돼[ \t]+있다|이다",
            StatementPolarity.POSITIVE,
            StatementCertainty.CERTAIN,
            False,
        ),
        (
            r"되지[ \t]+않(?:는다|았다)|이[ \t]+아니다",
            StatementPolarity.NEGATIVE,
            StatementCertainty.CERTAIN,
            False,
        ),
        (
            r"된다고[ \t]+가정(?:한다|하자)",
            StatementPolarity.POSITIVE,
            StatementCertainty.CERTAIN,
            True,
        ),
        (
            r"될[ \t]+가능성이[ \t]+있다",
            StatementPolarity.POSITIVE,
            StatementCertainty.UNCERTAIN,
            False,
        ),
    )
    return terms + particles_and_stem.replace(stem, f"(?P<anchor>{stem})"), forms


def _attribute_forms(subject: str, target: str, predicate: Predicate) -> tuple[str, tuple]:
    words = ATTRIBUTE_WORDS[predicate]
    pattern = (
        rf"(?P<subject>{re.escape(subject)})의[ \t]+(?P<anchor>{words})"
        rf"(?:은|는|도)[ \t]+(?P<target>{re.escape(target)})"
    )
    return pattern, COPULA_ENDS


def _name_token(value: str) -> bool:
    # Extracted names remain available to the entity-only path. Claim roles use a
    # smaller grammar so model-supplied names cannot absorb a qualifying phrase.
    tokens = value.split(" ")
    if len(tokens) > 1 and (
        len(tokens) != 2
        or not NAME_HEAD.fullmatch(tokens[-1])
        or NON_NAME_PARTICLE.search(tokens[0])
    ):
        return False
    return all(
        token
        and token[0].isalnum()
        and any(char.isalpha() for char in token)
        and all(
            char.isalnum() or unicodedata.category(char).startswith("M") or char in "-_·"
            for char in token
        )
        for token in tokens
    )


def verify_claim(
    document: Document,
    window: Window,
    claim: RawClaim,
) -> tuple[VerifiedClaim | None, str | None, SourceSpan | None]:
    predicate = normalize_predicate(claim.predicate)
    is_relation = isinstance(claim, RawRelation)
    if predicate is None or (predicate in RELATIONS) != is_relation:
        return None, "unsupported_predicate", None
    offsets, error = trusted_offsets(document.text, claim.evidence, claim.start, window)
    if error:
        return None, error, None
    if len(offsets) != 1:
        return None, "ambiguous_text", None
    quote_start = offsets[0]
    quote_end = quote_start + len(claim.evidence)
    quote = document.span(quote_start, quote_end)
    context = document.context(quote_start)
    if quote_end > context.end:
        return None, "cross_context_quote", quote
    if document.blocked(context.start, context.end):
        return None, "suspected_instruction", quote
    full_context = document.text[context.start : context.end]
    if (
        NON_DECLARATIVE.search(full_context)
        or ATTRIBUTION.search(full_context)
        or not _name_token(claim.subject)
        # A raw name must not absorb a particle chain in "기관에서만은" or "기관에서만의".
        or NON_AGENT_END.search(claim.subject)
        or (is_relation and not _name_token(claim.object))
    ):
        return None, "unsupported_semantics", quote
    start, body = _trimmed_context(document.text, context)
    value = None
    if is_relation:
        target_text = claim.object
        pattern, forms = _relation_forms(claim.subject, target_text, predicate)
    elif isinstance(claim, RawAttribute):
        target_text = claim.value
        pattern, forms = _attribute_forms(claim.subject, target_text, predicate)
        value = normalize_literal(predicate, target_text)
        if value is None:
            return None, "unsupported_value", quote
    else:
        raise TypeError("claim must be an attribute or relation")
    if claim.subject not in claim.evidence or target_text not in claim.evidence:
        return None, "quote_missing_component", quote
    for ending, polarity, certainty, hypothetical in forms:
        match = re.fullmatch(f"{pattern}(?:{ending})", body)
        if match:
            subject, target, anchor = (match.span(name) for name in ("subject", "target", "anchor"))
            citing = (subject, target, anchor)
            if not all(quote_start <= start + lo and start + hi <= quote_end for lo, hi in citing):
                return None, "quote_missing_component", quote
            return (
                VerifiedClaim(
                    predicate=predicate,
                    subject=document.span(start + subject[0], start + subject[1]),
                    target=document.span(start + target[0], start + target[1]),
                    evidence=context,
                    polarity=polarity,
                    certainty=certainty,
                    is_hypothetical=hypothetical,
                    value=value,
                    anchor=document.span(start + anchor[0], start + anchor[1]),
                ),
                None,
                None,
            )
    return None, "unsupported_semantics", quote


def plausible_claim_contexts(
    document: Document, supported: set[SourceSpan]
) -> tuple[SourceSpan, ...]:
    """Detect a limited class of unprocessed affirmative or scoped business claim cues."""
    found = set()
    for match in CLAIM_LEXEMES.finditer(document.text):
        context = document.context(match.start())
        if context not in supported and not document.blocked(context.start, context.end):
            found.add(context)
    return tuple(sorted(found, key=lambda span: span.start))
