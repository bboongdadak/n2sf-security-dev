"""Synthetic type admission from independently verified claims, not sentence templates.

The same source verifier as extraction is rerun without an LLM. All input must
be accounted for by eligible claims. This is not real-world public authority.
"""
from collections import defaultdict
from dataclasses import dataclass
import re
from uuid import UUID

from security_engine.core.models import (
    AnalysisResult, AnalysisStatus, EntityReference, LiteralValue,
    StatementCertainty, StatementOrigin, StatementPolarity,
)
from security_engine.core.extraction.clauses import recoverable_claims
from security_engine.core.extraction.claims import verify_claim, _name_token
from security_engine.core.extraction.normalization import rule_candidates
from security_engine.core.extraction.raw import RawAttribute, RawRelation
from security_engine.core.extraction.source import Document, Window
from security_engine.core.extraction.vocabulary import EntityType, Predicate

_AMBIGUOUS = re.compile(r"^(?:해당|동일|관련|기존|신규|다른|이전|상기|미확인|정체불명|모든|여러|각|그|저)")
_RESTRICTED = re.compile(r"기밀|비밀|극비|비공개|비밀번호|암호|인증토큰|개인정보|주민등록|패스워드")
_ACTOR = re.compile(r"(?:대학교|대학|연구원|연구소|공사|기관|센터|부서|팀|회사|기업|부)$")
_SYSTEM = re.compile(r"시스템$")

@dataclass(frozen=True)
class CheckedClaim:
    category: str
    system: str
    system_id: UUID
    operator: str | None = None
    operator_id: UUID | None = None

@dataclass(frozen=True)
class CheckedInput:
    category: str
    claims: tuple[CheckedClaim, ...]


def checked_input(analysis: AnalysisResult) -> CheckedInput | None:
    if (analysis.status is not AnalysisStatus.SUCCESS
            or analysis.input.context.organization_id != "synthetic-local"):
        return None
    text = analysis.input.text
    if not text.strip() or len(text) > 4096 or _RESTRICTED.search(text):
        return None
    doc = Document.read(analysis.input.input_id, text)
    window = Window(0, len(text))
    mentions = {m.mention_id: m for m in analysis.mentions}
    entities = {e.entity_id: e for e in analysis.entities}
    if not analysis.statements or len(analysis.statements) > 16:
        return None
    if any(e.identifiers or not e.mention_ids for e in entities.values()):
        return None
    offered = defaultdict(set)
    for m in mentions.values():
        try:
            offered[m.source_span].add(EntityType(m.entity_type))
        except ValueError:
            return None
    scope = recoverable_claims(doc, window, offered)
    if scope.unresolved or scope.unverified:
        return None
    dates = tuple(r for r in rule_candidates(analysis.input.input_id, text) if r.kind is EntityType.DATE)
    used_entities = set()
    used_mentions = set()
    covered = set()
    matched = set()
    claims = []

    def role(entity, kinds, suffix):
        if entity is None or entity.entity_type not in kinds:
            return None
        spans = tuple(mentions[mid].source_span for mid in entity.mention_ids)
        names = {text[s.start:s.end] for s in spans}
        if len(names) != 1 or any(mentions[mid].entity_type != entity.entity_type for mid in entity.mention_ids):
            return None
        name = next(iter(names))
        if (not _name_token(name) or not suffix.search(name) or _AMBIGUOUS.search(name)
                or suffix.fullmatch(name)):
            return None
        return name, spans

    for st in analysis.statements:
        if (st.origin is not StatementOrigin.EXTRACTED or st.polarity is not StatementPolarity.POSITIVE
                or st.certainty is not StatementCertainty.CERTAIN or st.is_hypothetical):
            return None
        subject = entities.get(st.subject.entity_id)
        if st.predicate == "operates" and isinstance(st.object, EntityReference):
            actor, asset = subject, entities.get(st.object.entity_id)
            actor_role = role(actor, {"organization", "department"}, _ACTOR)
            asset_role = role(asset, {"information_system"}, _SYSTEM)
            if not actor_role or not asset_role:
                return None
            operator, subjects = actor_role
            system, targets = asset_role
            category = "operation"
            value = None
            target_values = ((s, system) for s in targets)
        elif st.predicate == "scheduled_for" and isinstance(st.object, LiteralValue):
            actor, asset = None, subject
            asset_role = role(asset, {"information_system"}, _SYSTEM)
            if not asset_role or st.object.datatype.value != "string":
                return None
            system, subjects = asset_role
            category, operator, value = "schedule", None, st.object.value
            target_values = ((r.source_span, text[r.source_span.start:r.source_span.end])
                             for r in dates if r.normalized_value == value)
        else:
            return None
        target_values = tuple(target_values)
        proofs = set(scope.claims)
        # Simple clauses not covered by the recovery parser are verified directly.
        for source in subjects:
            for target, surface in target_values:
                for span in st.source_spans:
                    common = dict(subject=text[source.start:source.end], predicate=st.predicate,
                                  evidence=text[span.start:span.end], start=span.start,
                                  polarity=st.polarity, certainty=st.certainty,
                                  is_hypothetical=False)
                    try:
                        raw = (RawRelation(**common, object=surface) if category == "operation"
                               else RawAttribute(**common, value=surface))
                        proof, _, _ = verify_claim(doc, window, raw)
                    except ValueError:
                        proof = None
                    if proof is not None:
                        proofs.add(proof)
        valid = [p for p in proofs if p.predicate.value == st.predicate and p.subject in subjects
                 and p.target in {s for s, _ in target_values} and p.value == value
                 and p.polarity is st.polarity and p.certainty is st.certainty
                 and not p.is_hypothetical and p.reference is None
                 and set(p.source_spans) == set(st.source_spans)]
        if len(valid) != 1 or valid[0] in matched:
            return None
        proof = valid[0]
        # A historical operation must not be interpreted as present ownership.
        if category == "operation" and re.search(r"(?:했다|하였다|했습니다|하였습니다)[.!。！]?$", text[proof.evidence.start:proof.evidence.end]):
            return None
        matched.add(proof)
        for s in proof.source_spans:
            covered.update(range(s.start, s.end))
        for e, span in ((asset, proof.target if actor else proof.subject), (actor, proof.subject)):
            if e is not None:
                used_entities.add(e.entity_id)
                used_mentions.update(mid for mid in e.mention_ids if mentions[mid].source_span == span)
        if category == "schedule":
            for e in entities.values():
                if e.entity_type == "date" and all(mentions[mid].source_span == proof.target for mid in e.mention_ids):
                    used_entities.add(e.entity_id)
                    used_mentions.update(e.mention_ids)
        claims.append(CheckedClaim(category, system, asset.entity_id, operator,
                                   actor.entity_id if actor is not None else None))
    if used_entities != set(entities) or used_mentions != set(mentions):
        return None
    # No missing extracted clause, unexplained text or unverified payload.
    if scope.claims - matched or any(i not in covered and not (c.isspace() or c == ".") for i,c in enumerate(text)):
        return None
    category = claims[0].category if len(claims) == 1 else "compound"
    return CheckedInput(category, tuple(claims))


def checked_claim(analysis: AnalysisResult) -> CheckedClaim | None:
    checked = checked_input(analysis)
    return checked.claims[0] if checked and len(checked.claims) == 1 else None
