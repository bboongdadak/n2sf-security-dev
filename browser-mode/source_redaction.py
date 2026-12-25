"""Conservative source-only *removal candidates* for the external synthetic MVP.

This does not declare any text public, recover missing model claims, or change
Track B analysis status. Only an independently re-analyzed replacement that
passes the existing O classification and combination policy may be released.
"""
from dataclasses import dataclass, field
import re

from security_engine.core.extraction.normalization import IP, AMOUNT, normalize_literal
from security_engine.core.extraction.source import Document, sentence_ends
from security_engine.core.extraction.vocabulary import Predicate
from security_engine.core.models import AnalysisStatus, AnalysisIssueCode

# Full standalone positive statements only. The owner is opaque, not an
# independently authenticated identity. Never remove an arbitrary substring.
_OWNER = r'[가-힣A-Za-z][가-힣A-Za-z0-9_-]{0,39}'
_DEVICE_LABEL = r'장비[ \t]+[A-Z][A-Z0-9_-]{0,7}'
_PATTERNS = (
    (Predicate.IP_ADDRESS, re.compile(
        rf'(?:{_OWNER}|{_DEVICE_LABEL})의[ \t]+(?:[Ii][Pp](?:[ \t]*주소)?|아이피[ \t]*주소)(?:은|는)[ \t]+(?P<value>{IP})[ \t]*(?:이다|입니다)\.?')),
    (Predicate.BUDGET, re.compile(
        rf'(?:{_OWNER}의[ \t]+|사업[ \t]+)(?:예산|예산액)(?:은|는)[ \t]+(?P<value>{AMOUNT})[ \t]*(?:이다|입니다)\.?')),
)
# Do not silently sanitize a passage asserting a stronger restriction or
# containing suspicious instruction/quotation/conditional context.
_UNSAFE_CONTEXT = re.compile(r'''["'“”‘’「」『』`<>\[\]{}()]|기밀|극비|비밀|비공개|비밀번호|패스워드|인증토큰|개인정보|주민등록|만약|가정|조건|경우''')


@dataclass(frozen=True)
class SourceRedaction:
    replacement: str = field(repr=False)
    spans: tuple[tuple[int, int, str], ...]


def candidate(analysis, classification, policy):
    """Return exact removed spans and a proposed remainder, or None.

    Never run on failed/processing-error analysis, C data, unknown policy, or
    mixed context with an existing protective span not fully removed. This is
    restricted to the original external synthetic policy's supported S rules.
    """
    if (analysis.input.context.organization_id != 'synthetic-local'
            or policy.organization_id != 'synthetic-local'
            or policy.policy_id != 'browser-external-synthetic-demo'
            or analysis.status not in (AnalysisStatus.SUCCESS, AnalysisStatus.PARTIAL)
            or AnalysisIssueCode.PROCESSING_ERROR in analysis.issues
            or classification.recommended_grade not in (None, 'S')
            or any(r.grade == 'C' for r in policy.statement_rules)):
        return None
    text = analysis.input.text
    if not text or len(text) > 4096 or _UNSAFE_CONTEXT.search(text):
        return None
    if any(not (ch.isprintable() or ch in '\t\r\n') for ch in text):
        return None
    if Document.read(analysis.input.input_id, text).suspicious:
        return None
    allowed = {r.predicate:r.rule_id for r in policy.statement_rules
               if r.grade == 'S' and r.subject_type is None and not r.subject_names}
    removed = list(standalone_spans(text, allowed))
    return _validated_replacement(text, removed, classification)


def standalone_spans(text, allowed):
    """Match only whole IP or budget statements, including their owner."""
    start = 0
    for end in sentence_ends(text):
        clause = text[start:end]
        left = start + len(clause) - len(clause.lstrip())
        right = start + len(clause.rstrip())
        for predicate, pattern in _PATTERNS:
            if predicate.value not in allowed:
                continue
            match = pattern.fullmatch(text[left:right])
            if match and normalize_literal(predicate, match['value']) is not None:
                yield left, right, allowed[predicate.value]
                break
        start = end


def _validated_replacement(text, removed, classification):
    if not removed or len(removed) > 8:
        return None
    # The original classifier may know about more sensitive material. Do not
    # bypass it simply because one rule-based candidate could be removed.
    if any(e.grade != 'S' or not all(any(a <= s.start < s.end <= b for a,b,_ in removed)
                for s in e.source_spans) for e in classification.evidence):
        return None
    pieces = []; cursor = 0
    for a,b,_ in removed:
        pieces.append(text[cursor:a]); cursor = b
    pieces.append(text[cursor:])
    replacement = ''.join(pieces).strip()
    if not replacement or not any(c.isalnum() for c in replacement) or replacement == text:
        return None
    return SourceRedaction(replacement, tuple(removed))
