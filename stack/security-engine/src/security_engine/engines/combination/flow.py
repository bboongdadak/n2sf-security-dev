"""Delivery, policy gates and authority records for one conversation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha256
from threading import RLock
from unicodedata import category
from uuid import uuid4

from security_engine.engines.classification.university_criteria import assess_verified_asset

from . import general_review, grounding, prompts, publication, relations, semantic
from .codec import digest
from .ledger import Blocked
from .policy import decision, report


@dataclass(frozen=True)
class Record:
    reference: str
    excerpts: tuple[str, ...]
    verified: frozenset[str]
    links: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True)
class Registry:
    records: tuple[Record, ...]
    revision: str

    @classmethod
    def load(cls, manifest, *, expected_digest, sources):
        """expected_digest must be pinned separately by the trusted host."""
        if digest(manifest) != expected_digest or type(manifest) is not list:
            raise ValueError("UNTRUSTED_REGISTER")
        documents = {s.identifier: s for s in sources if s.provenance == "host"}
        catalog, _ = semantic.policies()
        active = []
        used = set()
        covered = set()
        for entry in manifest:
            ref = entry["reference"]
            if type(ref) is not str or not ref.strip() or ref in used:
                raise ValueError("INVALID_REFERENCE")
            used.add(ref)
            status = entry["status"]
            if status not in ("active", "revoked"):
                raise ValueError("UNRESOLVED_STATUS")
            if entry.get("scope", "verbatim") not in ("verbatim", "content"):
                raise ValueError("UNRESOLVED_SCOPE")
            links = []
            excerpts = []
            for part in entry["parts"]:
                doc = documents.get(part["source"])
                quote = part["literal"]
                if not doc or digest(doc.text) != part["revision"] or not isinstance(quote, str):
                    raise ValueError("STALE_DOCUMENT")
                if (
                    not quote.strip()
                    or doc.text.count(quote) != 1
                    or not any(c.isalnum() for c in quote)
                ):
                    raise ValueError("INVALID_EXCERPT")
                if any(quote in q or q in quote for q in excerpts):
                    raise ValueError("OVERLAPPING_EXCERPTS")
                excerpts.append(quote)
                if entry.get("scope") == "content":
                    links.append((doc.identifier, doc.revision, quote))
            key = frozenset(excerpts)
            if len(key) < 2 or key in covered:
                raise ValueError("CONFLICTING_RECORD")
            covered.add(key)
            if status == "revoked":
                continue
            facts = frozenset(entry["verified"])
            check = assess_verified_asset(catalog, "IT-05", facts, profile="baseline")
            if not check.recommended_grade or check.recommended_grade.value != "C":
                raise ValueError("UNVERIFIED_DESIGNATION")
            active.append(Record(ref, tuple(excerpts), facts, tuple(links)))
        return cls(tuple(active), expected_digest)

    def bindings(self, text, base):
        """Only checked, complete original-text citations can attest a paraphrase."""
        if base.get("grade") != "O":
            return frozenset()
        result = set()
        for hit in base["hits"]:
            if (
                hit.get("proof") not in ("PAIRED_NOTICES", "PAIRED_CLAUSES")
                or not hit.get("confirmed")
                or hit.get("provenance") != "host"
                or hit.get("grade") != "O"
            ):
                continue
            result.add((hit["source"], hit["revision"], ""))
            pair = hit["witnesses"]
            if len(pair) != 2 or pair[0]["citation"] != pair[1]["citation"]:
                continue
            if hit["proof"] == "PAIRED_CLAUSES":
                lo, hi = pair[0]["message_span"]
                if ("FULL", hit["source"], (lo, hi)) in base["partition"] and all(
                    v["relation"] == "FULL"
                    and v["source"] == hit["source"]
                    and v["phrase"] == text[lo:hi]
                    and v["message_span"] == (lo, hi)
                    for v in pair
                ):
                    result.add((hit["source"], hit["revision"], pair[0]["citation"], lo, hi))
                continue
            if all(
                v["source"] == hit["source"]
                and v["phrase"] == text
                and v["message_span"] == (0, len(text))
                for v in pair
            ):
                result.add((hit["source"], hit["revision"], pair[0]["citation"]))
        return frozenset(result)

    def match(self, lines, bindings=(), *, check_partial=False):
        if bindings and len(lines) != len(bindings):
            raise ValueError("INVALID_RECEIPTS")
        for record in self.records:
            spans = []
            projections = []
            for idx, quote in enumerate(record.excerpts):
                found = _locate(lines, quote)
                if found is None and record.links:
                    link = record.links[idx]
                    for n, cited in enumerate(bindings, 1):
                        clause = next((e for e in cited if len(e) == 5 and e[:3] == link), None)
                        if clause:
                            found = (n, clause[3], clause[4])
                            projections.append((n, link[0], link[1]))
                            break
                        if link in cited or (check_partial and (*link[:2], "") in cited):
                            found = (n, 0, len(lines[n - 1]))
                            projections.append((n, link[0], link[1]))
                            break
                if found is None:
                    break
                spans.append(found)
            else:
                if check_partial:
                    return True
                return dict(
                    grade="C",
                    asset="IT-05",
                    name="공식 기밀 지정 업무자료",
                    refs=sorted({n for n, _, _ in spans}),
                    spans=spans,
                    checked=sorted(record.verified),
                    register=self.revision,
                    designation=record.reference,
                    projections=projections,
                    basis="REGISTERED_CONTENT" if projections else "VERIFIED_EXCERPTS",
                )
        return None


def _locate(lines, quote):
    # Distinguish whole excerpts from word prefixes. Unknown partial
    # matches have no authority to assert C.
    def boundary(c):
        return not c or c.isspace() or category(c).startswith("P")

    for n, text in enumerate(lines, 1):
        start = 0
        while (lo := text.find(quote, start)) >= 0:
            hi = lo + len(quote)
            if boundary(text[max(0, lo - 1) : lo]) and boundary(text[hi : hi + 1]):
                return n, lo, hi
            start = lo + 1
    return None


def fingerprint(text):
    return sha256(text.encode("utf8")).hexdigest()


@dataclass(frozen=True)
class Approval:
    fingerprint: str
    asset: str
    facts: frozenset[str]


@dataclass(frozen=True)
class Designation:
    documents: frozenset[str]
    facts: frozenset[str]


@dataclass(frozen=True)
class Authority:
    """Trusted application attestations only. Never parse from user input or GPT."""

    approvals: tuple[Approval, ...] = ()
    designations: tuple[Designation, ...] = ()
    registry: Registry | None = None

    def composite(self, lines, bindings=()):
        return self.registry.match(lines, bindings) if self.registry else None

    def classified(self, hashes):
        catalog, _ = semantic.policies()
        for record in self.designations:
            if record.documents and record.documents <= hashes:
                result = assess_verified_asset(catalog, "IT-05", record.facts, profile="baseline")
                if result.recommended_grade and result.recommended_grade.value == "C":
                    return record.documents
        return None

    def individual(self, text, *, release=None):
        base = semantic._describe(semantic._raw(text, release=release))
        h = fingerprint(text)
        if self.classified({h}):
            return dict(_official(text, "IT-05", "C"), classifier=base["classifier"])
        composite = self.composite([text])
        if composite:
            result = _official(text, "IT-05", "C")
            result["hits"][0].update(composite)
            return dict(result, classifier=base["classifier"])
        # External facts can complete a missing anonymity review ONLY for a
        # full-text public approval that already came from classification.classify.
        if base["classifier"]["grade"] != "O" or base.get("hold_reason") != "ANONYMITY_REVIEW":
            return base
        catalog, _ = semantic.policies()
        for record in self.approvals:
            if record.fingerprint != h or record.asset != base["hits"][0]["asset"]:
                continue
            checked = assess_verified_asset(catalog, record.asset, record.facts, profile="baseline")
            if (
                checked.recommended_grade
                and checked.recommended_grade.value == "O"
                and not checked.review_required
            ):
                finished = _official(text, record.asset, "O")
                finished["classifier"] = base["classifier"]
                return finished
        return base


def _official(text, asset, grade):
    return semantic._describe(
        report(
            [
                dict(
                    asset=asset,
                    baseline=grade,
                    candidate=grade,
                    confirmed=True,
                    kind="authority",
                    span=(0, len(text)),
                    quote=text,
                    reason="VERIFIED_RECORD",
                )
            ]
        )
    )


class Session:
    """Fail closed until the host acknowledges the exact allowed submission."""

    def __init__(
        self,
        *,
        authority=Authority(),
        verify_public=None,
        release=None,
        semantic_public=False,
        observe=None,
        scoped=True,
    ):
        if release is not None and type(release) is not semantic.PolicyRelease:
            raise ValueError("POLICY_SCOPE")
        self._observe = observe
        # Preserve the pinned v2 transport for the historical publication pilot.
        self._scoped = scoped and not semantic_public
        self._release = release
        self._sources = grounding.library(release) if semantic_public is True or release else ()
        self._semantic_sources = self._sources if semantic_public is True else ()
        self._publications = []
        self._citations = []
        self._verify_public = verify_public
        self._authority = authority
        self._sent = []
        self._fields = []
        self._reviewed = frozenset()
        self._pending = None
        self._bind_payload = False
        self._lock = RLock()
        self._checking = False

    @property
    def history(self):
        with self._lock:
            return tuple(self._sent)

    def confirm(self, ticket, *, delivered, sent_text=None):
        with self._lock:
            if type(delivered) is not bool or not self._pending or ticket != self._pending[0]:
                raise ValueError("INVALID_RECEIPT")
            if delivered:
                if (self._bind_payload or sent_text is not None) and (
                    type(sent_text) is not str or sent_text != self._pending[1]
                ):
                    raise ValueError("DELIVERY_MISMATCH")
                self._sent.append(self._pending[1])
                self._fields.append(self._pending[3])
                self._publications.append(self._pending[4])
                self._citations.append(self._pending[5])
                self._reviewed = self._pending[2]
            self._pending = None
            self._bind_payload = False

    def check(self, text, *, generate=None):
        with self._lock:
            if self._pending or self._checking:
                raise ValueError("PENDING_RECEIPT")
            self._checking = True
            try:
                return self._check(text, generate)
            finally:
                self._checking = False

    def review(self, text, *, generate=None, allow_general=False, attachment_input=None):
        """Return a decision without delivery. Only an ALLOW can have a ticket."""
        return self.check_original(
            text, generate=generate, allow_general=allow_general, attachment_input=attachment_input
        )

    def check_original(self, text, *, generate=None, audit=None, allow_general=False, attachment_input=None,
                       reviewable=None):
        """Issue only the unmodified input. Require an exact delivery receipt."""
        with self._lock:
            if self._pending or self._checking:
                raise ValueError("PENDING_RECEIPT")
            self._checking = True
            try:
                row = self._check(text, generate, audit=audit, allow_general=allow_general,
                                  attachment_input=attachment_input, reviewable=reviewable)
            finally:
                self._checking = False
            self._bind_payload = bool(row["ticket"])
            row["individual"].pop("alternative", None)
            return dict(row, payload=text if row["ticket"] else None)

    def prepare(self, text, *, generate=None, audit=None):
        """Opt into publication-only substitution. Send only payload, then confirm its text.

        check() is unchanged. A REPLACE decision is never permission to send the input.
        No network is touched except through the caller's explicit review adapters.
        """
        with self._lock:
            if self._pending or self._checking:
                raise ValueError("PENDING_RECEIPT")
            self._checking = True
            try:
                captured = []
                original = self._check(text, generate, captured)
                if (
                    not audit
                    or not captured
                    or original["stage"] != "INDIVIDUAL"
                    or original["action"] != "HOLD"
                    or original["issues"]
                    or original["individual"].get("hold_reason")
                    not in {"UNVERIFIED_PARAPHRASE", "PUBLIC_PROOF_INCOMPLETE"}
                ):
                    self._bind_payload = bool(original["ticket"])
                    return dict(
                        original,
                        payload=text if original["ticket"] else None,
                        original_action=original["action"],
                    )
                # A source replacement must not bypass a designation on the input itself.
                hashes = {fingerprint(t) for t in [*self._sent, text]}
                if self._authority.classified(hashes) or self._authority.composite(
                    [*self._sent, text]
                ):
                    return dict(
                        original,
                        action="BLOCK",
                        grade="C",
                        payload=None,
                        original_action="BLOCK",
                        issues=["CLASSIFIED_INPUT_SET"],
                    )
                reading, docs = captured[0]
                try:
                    doc = publication.propose(text, reading, docs, audit)
                except Blocked:
                    raise
                except Exception:
                    return dict(
                        original,
                        payload=None,
                        original_action="HOLD",
                        issues=["NO_VERIFIED_OUTPUT"],
                    )
                # Ignore all user/model text when forming the outgoing packet.
                # Run the ordinary admission path, including history and C designations.
                resolved = self._check(doc.text, generate)
                allowed = bool(resolved["ticket"])
                self._bind_payload = allowed
                return dict(
                    resolved,
                    original_action="HOLD",
                    original=original["individual"],
                    publication=doc.identifier,
                    payload=doc.text if allowed else None,
                    action="REPLACE" if allowed else resolved["action"],
                )
            finally:
                self._checking = False

    def _review_individual(self, text, base, generate, captured, audit):
        enhanced = bool(self._semantic_sources) and publication.distinct_channels(
            generate, audit, self._observe
        )
        if enhanced:
            captured = []
        base = grounding.review(
            text, base, generate, self._semantic_sources, captured=captured, scoped=self._scoped
        )
        if (
            enhanced
            and captured
            and base["grade"] is None
            and not base["hits"]
            and base.get("hold_reason") in {"UNVERIFIED_PARAPHRASE", "PUBLIC_PROOF_INCOMPLETE"}
        ):
            reading, docs = captured[0]
            base = publication.review(text, base, reading, docs, audit, self._observe)
        return base

    def _review_history(self, lines, docs, fields, generate):
        req = relations.request(lines)
        token = json.loads(req["input"])["token"]
        review = relations.parse(lines, token, generate(req))
        signals, issues = relations.resolve(
            lines, review, bindings=(*self._fields, fields), sources=docs
        )
        next_facts = frozenset(
            (type(row).__name__, row.model_dump_json())
            for row in [*review.members, *review.bridges, *review.outcomes]
        )
        return signals, issues, next_facts

    def _assess_group(self, lines, docs, citations, fields, generate):
        """Apply the same designation and evidence gates to an explicit input group."""
        grade = None
        signals, issues = [], []
        next_facts = self._reviewed
        codes = [fingerprint(s) for s in lines]
        designated = self._authority.classified(set(codes))
        composite = self._authority.composite(lines, citations)
        direct, unresolved = relations.from_sources(docs)
        if designated:
            grade = "C"
            signals = [
                dict(
                    grade="C",
                    asset="IT-05",
                    name="공식 기밀 지정 업무자료",
                    refs=[i for i, k in enumerate(codes, 1) if k in designated],
                )
            ]
        elif composite:
            grade = "C"
            signals = [composite]
        elif direct:
            grade = "S"
            signals = direct
            issues.extend(unresolved)
        elif unresolved:
            issues.extend(unresolved)
        elif len(lines) > prompts.MAX_LINES:
            issues.append("HISTORY_LIMIT")
        elif not generate:
            issues.append("REVIEW_REQUIRED")
        else:
            signals, issues, next_facts = self._review_history(lines, docs, fields, generate)
            if not self._reviewed <= next_facts:
                issues.append("PREVIOUS_EVIDENCE_CHANGED")
            if signals:
                grade = "S"
            elif not issues:
                grade = "O"
        if (
            grade == "O"
            and self._authority.registry
            and self._authority.registry.match(lines, citations, check_partial=True)
        ):
            grade = None
            issues.append("INCOMPLETE_DESIGNATION_PROOF")
        return grade, signals, issues, next_facts

    def _inspect(self, text, generate, captured=None, *, audit=None, allow_general=False,
                 attachment_input=None, reviewable=None):
        component = None
        prompts.validate([text], single_ok=True)
        base = self._authority.individual(text, release=self._release)
        linked = None
        signals = []
        issues = []
        next_facts = self._reviewed
        stage = "INDIVIDUAL"
        grade = base["grade"]
        general = None
        try:
            if grade is None and base.get("hold_reason") == "ANONYMITY_REVIEW":
                # This is an evidence gap, not a task a semantic model can resolve.
                if self._verify_public:
                    proof = self._verify_public(text)
                    if isinstance(proof, Approval):
                        base = Authority(approvals=(proof,)).individual(text, release=self._release)
                        grade = base["grade"]
            elif grade is None and generate:
                base = self._review_individual(text, base, generate, captured, audit)
                grade = base["grade"]
                if allow_general and grade is None:
                    try:
                        general, reason = general_review.assess(
                            text, base, generate, attachment_input=attachment_input
                        )
                    except ValueError:
                        base = dict(base, general_review="GENERAL_RESPONSE_INVALID")
                        raise
                    if reason:
                        base = dict(base, general_review=reason)
                    if general:
                        base = dict(
                            base,
                            status="GENERAL",
                            category=general,
                            verified_general=True,
                            review_required=False,
                            hold_reason=None,
                            action="ALLOW",
                        )
            if grade == "O" and base["classifier"]["grade"] != "O":
                if not (
                    self._sources
                    and base.get("public_basis") == "SOURCE_FACTS"
                    and base["assessment"]["recommended_grade"] == "O"
                    and not base["assessment"]["review_required"]
                ):
                    raise ValueError("PUBLIC_GATE")
            fields = grounding.bindings(text, base, self._sources)
            source = grounding.matched_source(text, base, self._sources)
            evidence = frozenset()
            # A possible human decision still needs the designation and history checks.
            undecided = bool(reviewable and not general and grade is None and reviewable(base))
            if (grade == "O" or general or undecided) and self._authority.registry:
                evidence = self._authority.registry.bindings(text, base)
                single = self._authority.composite([text], [evidence])
                if single:
                    general = None
                    grade = "C"
                    base = dict(_official(text, "IT-05", "C"), classifier=base["classifier"])
                    base["hits"][0].update(single)
                elif self._authority.registry.match([text], [evidence], check_partial=True):
                    general = None
                    grade = None
                    base = dict(
                        base, grade=None, action="HOLD", status="UNRESOLVED", review_required=True
                    )
                    issues.append("INCOMPLETE_DESIGNATION_PROOF")
            if grade == "O" or general or (undecided and grade is None and not issues):
                component = (fields, source, evidence)
            if component and self._sent:
                stage = "COMBINATION"
                grade = None
                lines = [*self._sent, text]
                grade, signals, group_issues, next_facts = self._assess_group(
                    lines,
                    (*self._publications, source),
                    (*self._citations, evidence),
                    fields,
                    generate,
                )
                issues.extend(group_issues)
                linked = grade
                if general and grade == "O":
                    # The join is clear. The question itself has no university asset grade.
                    grade = None
                if undecided and grade == "O":
                    # A clear join cannot resolve missing evidence on the individual input.
                    grade = None
                    stage = "INDIVIDUAL"
        except Blocked:
            raise
        except Exception:
            grade = None
            issues.append("REVIEW_FAILED")
        general_allowed = general and not issues and (not self._sent or linked == "O")
        return (
            dict(
                individual=base,
                stage=stage,
                combination=linked,
                signals=signals,
                issues=issues,
                grade=grade,
                action="ALLOW" if general_allowed else decision(grade),
                ticket=None,
                history_size=len(self._sent),
                raised=stage == "COMBINATION" and grade in {"C", "S"},
            ),
            component,
            next_facts,
        )

    def _check(self, text, generate, captured=None, *, audit=None, allow_general=False,
               attachment_input=None, reviewable=None):
        row, component, facts = self._inspect(
            text, generate, captured, audit=audit, allow_general=allow_general,
            attachment_input=attachment_input, reviewable=reviewable
        )
        if row["action"] == "ALLOW":
            ticket = uuid4().hex
            self._pending = (ticket, text, facts, *component)
            row["ticket"] = ticket
        elif reviewable and component and row["action"] == "HOLD":
            # No ticket while waiting. Only the host retains this in-memory continuation.
            previous = tuple(self._sent)
            def reserve():
                with self._lock:
                    if self._checking or self._pending or previous != tuple(self._sent):
                        raise ValueError("HISTORY_CHANGED")
                    ticket = uuid4().hex
                    self._pending = (ticket, text, facts, *component)
                    self._bind_payload = True
                    return ticket, text
            row["_reserve"] = reserve
        return row
