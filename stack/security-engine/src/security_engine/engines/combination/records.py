"""Locate owners, attributes and values in the original record."""

from dataclasses import dataclass
from typing import Literal

from . import input_evidence, policy, semantic
from .codec import digest
from .source_proof import require


class EvidenceLink(input_evidence.Evidence):
    link: Literal[
        "LEGACY", "DIRECT", "CONTINUATION", "FORM", "CORRECTION", "PROXY", "IDENTITY", "RECORD"
    ]
    bridge: str
    rival: str
    origin: str

    @classmethod
    def from_legacy(cls, text, claim):
        """Compatibility mode. Do not invent evidence omitted by a reviewer."""
        return cls.from_review(text, claim, "LEGACY", text, "")

    @classmethod
    def from_review(cls, text, claim, link, bridge, rival):
        return cls(**claim.model_dump(), link=link, bridge=bridge, rival=rival, origin=digest(text))


@dataclass(frozen=True)
class Bound:
    claim: EvidenceLink
    region: tuple
    spans: dict
    aligned_role: bool

    def intersects(self, other, key):
        return (
            key in self.spans
            and key in other.spans
            and not semantic._apart(self.spans[key], other.spans[key])
        )


def positions(text, quote):
    result = []
    i = 0
    require(quote.strip() and quote == quote.strip(), "EMPTY_QUOTE")
    while (i := text.find(quote, i)) >= 0:
        j = i + len(quote)
        if not (
            (i and text[i - 1].isdigit() and quote[0].isdigit())
            or (j < len(text) and text[j].isdigit() and quote[-1].isdigit())
        ):
            result.append((i, j))
        i += 1
    require(result, "UNBOUND_QUOTE")
    return result


def embedded_status(text, claim, peer):
    """A student-specific fact can itself carry the role, with separate context.
    Use only affirmative academic records. Never use a payment or identity alone.
    """
    if not (
        claim.asset in {"SCH-12", "SCH-18"}
        and claim.link == peer.link
        and claim.link in {"DIRECT", "CONTINUATION", "CORRECTION"}
        and not (claim.rival or peer.rival)
        and text.count(claim.person) == 1
        and claim.student
        and peer.student
        and peer.student in peer.value
        and (claim.value in peer.value or peer.value in claim.value)
        and (claim.context in peer.context or peer.context in claim.context)
        and any(ch.isalpha() for ch in claim.context.replace(claim.value, ""))
    ):
        return False
    # A second, narrower role citation or a disjoint academic record is mandatory.
    return (peer.student != peer.value and peer.student in claim.student) or (
        claim.asset == "SCH-18"
        and claim.context == peer.context
        and semantic._apart(semantic._span(text, claim.context), semantic._span(text, claim.value))
    )


def locate(text, claim, item, peer, *, record_scope=False, structured=False, embedded=False):
    require(
        claim.origin == digest(text)
        and claim.scope == text
        and claim.state == "asserted"
        and not claim.focus,
        "STALE_OR_UNASSERTED",
    )
    region = semantic._span(text, claim.bridge)
    required = set(item.required_facts)
    require(bool(claim.person) == ("person_linked" in required), "OWNER_REQUIREMENT")
    require(not claim.person or claim.person.isalpha(), "INVALID_PERSON")
    require(
        claim.context and claim.value and any(ch.isalpha() for ch in claim.context), "NO_CONTENT"
    )
    if claim.rival:
        require(claim.rival != claim.person and claim.rival in text, "COMPETING_OWNER")
    if claim.asset == "SCH-10":
        require(
            claim.identity == "STUDENT"
            and claim.person == claim.value
            and claim.link in ("IDENTITY", "LEGACY"),
            "NOT_AN_IDENTITY",
        )
    spans = {}
    aligned_role = False
    for key in ("person", "context", "value", *input_evidence.EXTRA):
        quote = getattr(claim, key)
        if not quote:
            continue
        matches = [(u, v) for u, v in positions(text, quote) if region[0] <= u < v <= region[1]]
        if len(matches) > 1 and key == "student" and "person" in spans:
            # Repeated titles are meaningful only at the owner's boundary.
            who = spans["person"]
            adjacent = [
                (u, v)
                for u, v in matches
                if (v <= who[0] and not text[v : who[0]].strip())
                or (who[1] <= u and not text[who[1] : u].strip())
            ]
            # A shorter, unique source interval may select one of several
            # occurrences. It must bind the very same owner, field and value.
            # This can protect the record, not certify the person's identity.
            if (
                not adjacent
                and claim.link == peer.link == "CONTINUATION"
                and claim.student == peer.student
                and claim.context == peer.context
                and claim.value == peer.value
                and not (claim.rival or peer.rival)
                and text.count(claim.person) == 1
                and text.count(claim.value) == 1
                and text.count(claim.context) == 1
            ):
                lo, hi = semantic._span(text, peer.bridge)
                common = [m for m in matches if lo <= m[0] < m[1] <= hi]
                if len(common) == 1 and all(
                    lo <= spans[k][0] < spans[k][1] <= hi for k in ("person", "context", "value")
                ):
                    adjacent = common
                    aligned_role = True
            matches = adjacent
            if not matches and peer.student and text.count(peer.student) == 1:
                # A longer verbatim role in the other reading can select a
                # short, repeated label. It must still precede this owner
                # in the same clause, or be directly attached to them.
                u, v = semantic._span(text, peer.student)
                candidates = [
                    (x, y)
                    for x, y in positions(text, quote)
                    if region[0] <= u <= x < y <= v <= who[0]
                    and not any(ch in text[v : who[0]] for ch in ".,;!?\n")
                    and not any(ch.isspace() for ch in text[v : who[0]].strip())
                ]
                matches = candidates
        if key == "person" and len(matches) > 1 and claim.link == "FORM" and claim.record:
            # A second occurrence must be a signature in the same completed form.
            sign = semantic._span(text, claim.record)
            matches = [m for m in matches if semantic._apart(m, sign)]
        require(len(matches) == 1, "AMBIGUOUS_" + key.upper())
        spans[key] = matches[0]
    require(spans["context"] != spans["value"], "NO_DISTINCT_CONTENT")
    if "person" in spans and claim.asset != "SCH-10":
        require(
            semantic._apart(spans["person"], spans["value"])
            or (
                structured
                and claim.link == peer.link == "FORM"
                and "completed_record_verified" in required
                and not claim.rival
                and not peer.rival
                and claim.value == peer.value
                and text.count(claim.person) == 1
                and claim.person in claim.value
                and any(ch.isalpha() for ch in claim.value.replace(claim.person, ""))
                and "record" in spans
                and (
                    semantic._apart(spans["record"], spans["value"])
                    or (
                        embedded
                        and spans["value"][0]
                        <= spans["record"][0]
                        < spans["record"][1]
                        <= spans["value"][1]
                        and semantic._apart(spans["person"], spans["record"])
                        and peer.record in claim.value
                        and peer.record
                        and peer.context == claim.context
                        and (peer.record in claim.record or claim.record in peer.record)
                        and any(
                            ch.isalpha()
                            for ch in claim.value.replace(claim.person, "").replace(
                                claim.record, ""
                            )
                        )
                    )
                )
                and semantic._apart(spans["context"], spans["value"])
            ),
            "OWNER_AS_VALUE",
        )
    if "student_context_verified" in required:
        require(
            "student" in spans
            and (
                semantic._apart(spans["student"], spans["person"])
                or (
                    structured
                    and claim.person in claim.student
                    and text.count(claim.person) == 1
                    and not (claim.rival or peer.rival)
                    and any(ch.isalpha() for ch in claim.student.replace(claim.person, ""))
                    and not semantic._apart(spans["student"], spans["context"])
                    and semantic._apart(spans["student"], spans["value"])
                )
            )
            and any(ch.isalpha() for ch in claim.student)
            and (
                spans["student"] != spans["value"]
                or (embedded and embedded_status(text, claim, peer))
                or (
                    record_scope
                    and claim.asset == "SCH-18"
                    and claim.student != claim.context
                    and peer.student != peer.value
                    and peer.student
                    and claim.link == peer.link
                    and not claim.rival
                    and not peer.rival
                    and text.count(claim.person) == 1
                    and any(ch.isalpha() for ch in claim.context.replace(claim.value, ""))
                )
            ),
            "MISSING_ROLE",
        )
    if "nonpublic_work_record" in required:
        require(
            claim.link in ("RECORD", "LEGACY")
            and "nonpublic" in spans
            and semantic._apart(spans["nonpublic"], spans["value"]),
            "PRIVATE_RECORD",
        )
    if "completed_record_verified" in required:
        require(
            "record" in spans
            and spans["record"] != spans["value"]
            and spans["record"] != spans.get("nonpublic"),
            "NO_COMPLETION",
        )
    if claim.link == "LEGACY" and "\n" in claim.bridge and "person" in spans:
        # Line-oriented evidence must cite both the person and the value.
        require(not any(not ln.strip() for ln in claim.bridge.splitlines()), "DISCONNECTED_RECORD")
    elif claim.link not in ("FORM", "RECORD"):
        # Count only the covered record. A wider quote may include a
        # sender line. Do not remove anything between evidence spans.
        body = text[min(x for x, y in spans.values()) : max(y for x, y in spans.values())]
        units = [s for _, s in policy._parts(body) if s.strip()]
        if (
            record_scope
            and claim.link == peer.link == "CONTINUATION"
            and not (claim.rival or peer.rival)
        ):
            # Dialogue boundaries are turns. Punctuation-only segments are not turns.
            turns = body.splitlines()
            if (
                1 < len(turns) <= 3
                and all(any(ch.isalpha() for ch in row) for row in turns)
                and all(
                    len([p for _, p in policy._parts(row) if any(ch.isalnum() for ch in p)]) <= 2
                    for row in turns
                )
                and text.count(claim.person) == 1
                and claim.value == peer.value
                and all(
                    any(q in row for q in (claim.person, claim.context, claim.value) if q)
                    for row in turns
                )
            ):
                units = turns
        require(len(units) <= 3, "DISCONNECTED_RECORD")
    return Bound(claim, region, spans, aligned_role)


def form_role(text, a, b):
    """One header and one adjacent field label in the same record."""
    if not (
        a.claim.link == b.claim.link == "FORM"
        and a.intersects(b, "context")
        and a.intersects(b, "value")
        and not a.claim.rival
        and not b.claim.rival
    ):
        return False
    owner = a.spans["person"]
    for head, field in ((a, b), (b, a)):
        h0, h1 = head.spans["student"]
        f0, f1 = field.spans["student"]
        if (
            head.claim.student.endswith(field.claim.student)
            and h1 <= f0 < f1 <= owner[0]
            and not text[f1 : owner[0]].strip()
            and text[h1:f0].count("\n") == 1
            and text.count(head.claim.person) == 1
            and all(t.spans["context"][0] <= h0 < h1 <= t.spans["context"][1] for t in (a, b))
            and text.count(head.claim.student) == 1
            and not any(not ln.strip() for ln in text[h0 : owner[1]].splitlines())
        ):
            return True
    return False


def status_record(text, a, b):
    # A status change itself can establish student context. Both readers
    # must anchor that context to the same event and original owner.
    if not (
        a.claim.asset == "SCH-18"
        and a.claim.link == b.claim.link
        and a.claim.link in {"DIRECT", "CORRECTION", "CONTINUATION"}
        and not (a.claim.rival or b.claim.rival)
        and text.count(a.claim.person) == 1
        and a.intersects(b, "value")
        and a.intersects(b, "context")
    ):
        return False
    return all(
        any(
            t.spans[key][0] <= t.spans["student"][0] < t.spans["student"][1] <= t.spans[key][1]
            for key in ("context", "value")
        )
        for t in (a, b)
    ) and any(t.spans["student"] != t.spans["value"] for t in (a, b))


def reconcile(text, left, right, *, record_scope=False, structured=False, embedded=False):
    """Verify original coordinates, not the length or style of Korean paraphrases."""
    require(
        left is not right and left.asset == right.asset and left.person == right.person,
        "OWNER_OR_ASSET_CONFLICT",
    )
    item = semantic.policies()[0].asset(left.asset)
    require(
        item and item.domain == "scholarship" and item.baseline_grade.value == "S",
        "NOT_PROTECTED_SCHOLARSHIP",
    )
    a, b = (
        locate(
            text, x, item, y, record_scope=record_scope, structured=structured, embedded=embedded
        )
        for x, y in ((left, right), (right, left))
    )
    require(not semantic._apart(a.region, b.region), "DISJOINT_RECORDS")
    if left.person:
        require(a.spans["person"] == b.spans["person"], "OWNER_OCCURRENCE")
    if "student_context_verified" in item.required_facts:
        require(
            semantic._student_scope(
                text, a.spans["person"], [a.spans["student"], b.spans["student"]]
            )
            or form_role(text, a, b)
            or (record_scope and status_record(text, a, b))
            or (
                structured
                and item.asset_id == "SCH-18"
                and left.link == right.link == "CONTINUATION"
                and not (left.rival or right.rival)
                and text.count(left.person) == 1
                and a.spans["value"] == b.spans["value"]
                and a.intersects(b, "context")
                and any(not semantic._apart(t.spans["student"], t.spans["context"]) for t in (a, b))
                and all(semantic._apart(t.spans["value"], t.spans["context"]) for t in (a, b))
            ),
            "STATUS_CONFLICT",
        )
    if left.rival or right.rival:
        require(left.rival == right.rival, "COMPETING_OWNER")
    same_value = a.intersects(b, "value")
    same_topic = a.intersects(b, "context")
    if item.asset_id == "SCH-21":
        require(
            (a.intersects(b, "nonpublic") and (same_topic or a.intersects(b, "record")))
            or (
                record_scope
                and same_topic
                and a.intersects(b, "record")
                and a.spans["value"] == b.spans["value"]
                and left.link == right.link == "RECORD"
                and text.count(left.value) == 1
                and all(
                    t.claim.nonpublic.strip() and t.claim.nonpublic != t.claim.context
                    for t in (a, b)
                )
                and all(line.strip() for line in text.splitlines())
            ),
            "DIFFERENT_RECORD",
        )
    if not same_value:
        # The reviewers may have selected two distinct attributes of one
        # owner. Require an independent shared type cue, never select a
        # disputed amount, grade or effective state.
        shared_owner = (
            left.person
            and not left.rival
            and not right.rival
            and text.count(left.person) == 1
            and left.link not in ("CORRECTION", "PROXY")
            and right.link not in ("CORRECTION", "PROXY")
            and a.intersects(b, "student")
            and all(semantic._apart(t.spans["context"], t.spans["person"]) for t in (a, b))
        )
        if shared_owner and left.link == right.link == "LEGACY":
            shared_owner = len([p for _, p in policy._parts(text) if p.strip()]) <= 2

        # Two entries in one signed form or decision may be different.
        # Neither entry becomes an agreed value.
        require(
            same_topic
            and (
                shared_owner
                or (
                    record_scope
                    and "student_context_verified" not in item.required_facts
                    and left.link == right.link == "CONTINUATION"
                    and left.person
                    and text.count(left.person) == 1
                    and not (left.rival or right.rival)
                    and all(semantic._apart(t.spans["context"], t.spans["person"]) for t in (a, b))
                    and any(
                        all(
                            t.spans["context"][0]
                            <= z.spans["value"][0]
                            < z.spans["value"][1]
                            <= t.spans["context"][1]
                            for z in (a, b)
                        )
                        for t in (a, b)
                    )
                )
                or (left.link == right.link == "FORM" and a.intersects(b, "record"))
                or (left.link == right.link == "RECORD" and a.intersects(b, "nonpublic"))
                or (
                    left.link == right.link == "PROXY"
                    and left.rival
                    and left.rival == right.rival
                    and a.intersects(b, "student")
                )
            ),
            "DIFFERENT_VALUES",
        )
    checks = []
    for bound in (a, b):
        hit, missing = input_evidence._check(text, bound.claim, item, bound.spans)
        require(hit and not missing, "MISSING_POLICY_FACTS")
        checks.append(hit)
    # The presence of a protected asset is distinct from certifying a value.
    shared = a.spans["value"] == b.spans["value"]
    first = checks[0].copy()
    if a.aligned_role or b.aligned_role:
        first.update(review_required=True, role_review_required=True)
    if not shared:
        start = min(a.region[0], b.region[0])
        end = max(a.region[1], b.region[1])
        first.update(span=(start, end), quote=text[start:end], review_required=True)
        first.pop("citations", None)
    first.update(
        reason="BOUND_ASSET",
        exact_value_agreement=shared,
        evidence=[
            dict(link=c.claim.link, region=c.region, spans=c.spans, rival=c.claim.rival)
            for c in (a, b)
        ],
    )
    return first


def attach_record(session, text, row, generate):
    if (
        not generate
        or row["stage"] != "INDIVIDUAL"
        or row["grade"] not in (None, "S")
        or session._release.subject_index.locate(text)
    ):
        return
    base = row["individual"]
    try:
        # A raw rule may have stopped evaluation before the semantic pass.
        # Never replay a reader twice when it already returned a claim.
        if not session._seen and row["grade"] == "S":
            for reader in session.comparisons:
                reader(text)
        if len(session._seen) != 2:
            return
        pair = [session._seen[i][1] for i in range(2)]
        if not all(isinstance(c, EvidenceLink) for c in pair):
            return
        require(all(x[0] == text for x in session._seen.values()), "STALE_READING")
        hit = reconcile(
            text,
            *pair,
            record_scope=True,
            structured=True,
            embedded=True,
        )
        retained = [h for h in base["hits"] if h["kind"] == "rule" or h["asset"] != hit["asset"]]
        result = semantic._describe(
            dict(
                policy.report([*retained, hit], base["category"]),
                classifier=base["classifier"],
                issues=[],
                prior_issues=base.get("issues", []),
            )
        )
        require(result["grade"] == "S", "NO_DOWNGRADE")
        row.update(grade="S", action="BLOCK", individual=result)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as err:
        code = str(err)
        issues = [*base.get("issues", []), code if code.isupper() else "UNBOUND_LINK"]
        # A claim with an invalid link may not survive by way of the old
        # single-sentence validator. Independent rule hits remain active.
        if any(isinstance(v[1], EvidenceLink) for v in session._seen.values()):
            keep = [
                h
                for h in base["hits"]
                if h["kind"] == "rule"
                or (
                    h["asset"] == "SCH-10"
                    and "NAME_ONLY" in base.get("issues", [])
                    and code == "DIFFERENT_VALUES"
                )
            ]
            result = semantic._describe(
                dict(
                    policy.report(keep, base["category"]),
                    classifier=base["classifier"],
                    issues=issues,
                )
            )
            row.update(grade=result["grade"], action=result["action"], individual=result)
        else:
            base["issues"] = issues
    return


def inside(span, region):
    return region[0] <= span[0] < span[1] <= region[1]


def candidates(text, claim):
    require(
        claim.origin == digest(text)
        and claim.scope == text
        and claim.state == "asserted"
        and not claim.focus,
        "STALE_OR_UNASSERTED",
    )
    region = semantic._span(text, claim.bridge)
    require(all(line.strip() for line in claim.bridge.splitlines()), "RECORD_BREAK")
    fields = {}
    for name in ("person", "context", "value", *input_evidence.EXTRA):
        quote = getattr(claim, name)
        if quote:
            fields[name] = [p for p in positions(text, quote) if inside(p, region)]
            require(fields[name], "UNBOUND_" + name.upper())
    return region, fields


def align(left, right, key):
    """An occurrence can only be resolved by an independently quoted enclosing span."""
    pairs = []
    # For a fixed literal each list is sorted and all intervals have equal length.
    small, big = left[key], right[key]
    swap = small[0][1] - small[0][0] > big[0][1] - big[0][0]
    if swap:
        small, big = big, small
    i = 0
    for a in small:
        while i < len(big) and big[i][1] < a[1]:
            i += 1
        if i == len(big):
            break
        if inside(a, big[i]):
            require(
                not pairs and (i + 1 == len(big) or not inside(a, big[i + 1])),
                "AMBIGUOUS_" + key.upper(),
            )
            pairs.append((big[i], a) if swap else (a, big[i]))
    require(len(pairs) == 1, "UNRESOLVED_" + key.upper())
    return pairs[0]


def bind_fields(text, left, right):
    require(
        left is not right
        and left.asset != "SCH-10"
        and left.asset == right.asset
        and left.person == right.person,
        "OWNER_OR_ASSET_CONFLICT",
    )
    item = semantic.policies()[0].asset(left.asset)
    require(
        item
        and item.domain == "scholarship"
        and item.baseline_grade.value == "S"
        and "person_linked" in item.required_facts
        and left.person.isalpha(),
        "NOT_PERSONAL_S",
    )
    require(
        left.link == right.link
        and left.link not in ("LEGACY", "IDENTITY", "RECORD")
        and left.rival == right.rival,
        "INCOMPATIBLE_LINKS",
    )
    pair = left, right
    rows = [candidates(text, c) for c in pair]
    names = {"person", "context", "value"}
    names.update(k for k, v in input_evidence.EXTRA.items() if v in item.required_facts)
    required = sorted(names)
    maps = [row[1] for row in rows]
    require(all(names <= m.keys() for m in maps), "MISSING_POLICY_FIELDS")
    require(any(len(m[k]) > 1 for m in maps for k in required), "NO_OCCURRENCE_AMBIGUITY")
    resolved = {k: align(*maps, k) for k in required}
    owner = resolved["person"][0]
    # Repeated owner strings must be independently confined to one shared
    # occurrence. A second candidate in BOTH documents remains ambiguous.
    window = (max(r[0][0] for r in rows), min(r[0][1] for r in rows))
    require(inside(owner, window), "OWNER_OUTSIDE")
    if left.link != "FORM":
        for i, c in enumerate(pair):
            frame = text[
                min(v[i][0] for v in resolved.values()) : max(v[i][1] for v in resolved.values())
            ]
            units = [part for _, part in policy._parts(frame) if any(x.isalpha() for x in part)]
            require(
                len(units) <= 3
                and all(any(getattr(c, k) in unit for k in names) for unit in units),
                "DISCONNECTED_RECORD",
            )
    if left.rival:
        require(
            left.person != left.rival
            and left.link == "FORM"
            and all(left.rival in c.value for c in pair)
            and len(positions(text, left.rival)) == 1,
            "COMPETING_OWNER",
        )
    if len(positions(text, left.person)) > 1:
        require(
            left.link in ("FORM", "PROXY", "CONTINUATION")
            and len(positions(text, left.value)) == len(positions(text, right.value)) == 1
            and all(len(positions(text, c.context)) == 1 for c in pair),
            "MULTIPLE_RECORDS",
        )
    if left.link == "CORRECTION":
        require(left.value == right.value, "DISPUTED_CORRECTION")
    proofs = []
    for i, c in enumerate(pair):
        spans = {k: v[i] for k, v in resolved.items()}
        value = spans["value"]
        require(
            semantic._apart(owner, value)
            and c.context != c.value
            and any(x.isalpha() for x in c.context.replace(c.person, ""))
            and any(x.isalnum() for x in c.value.replace(c.person, "")),
            "NO_INDEPENDENT_FACT",
        )
        if "record" in names:
            require(
                c.record not in (c.person, c.value, c.nonpublic)
                and any(x.isalpha() for x in c.record.replace(c.person, "")),
                "NO_COMPLETION",
            )
        if "student" in names:
            role = spans["student"]
            require(
                not c.rival
                and len(positions(text, c.person)) == 1
                and any(x.isalpha() for x in c.student.replace(c.person, ""))
                and semantic._apart(role, value)
                and inside(role, window)
                and semantic._student_scope(text, owner, [role])
                and (
                    any(
                        c.person in line and c.student in line
                        for _, line in policy._parts(text[window[0] : window[1]])
                    )
                    or (inside(role, spans["context"]) and semantic._apart(role, owner))
                ),
                "UNBOUND_STUDENT",
            )
        hit, missing = input_evidence._check(text, c, item, spans)
        require(hit and not missing, "MISSING_POLICY_FACTS")
        proofs.append(hit)
    same = resolved["value"][0] == resolved["value"][1]
    result = proofs[0].copy()
    if not same:
        # Confirm asset presence only. Neither reading certifies a disputed value.
        result.update(quote=text[window[0] : window[1]], span=window)
        result.pop("citations", None)
    result.update(
        reason="JOINT_SOURCE_FIELDS",
        review_required=True,
        exact_value_agreement=same,
        evidence=[
            dict(link=c.link, region=rows[i][0], spans=p["citations"], rival=c.rival)
            for i, (c, p) in enumerate(zip(pair, proofs, strict=True))
        ],
    )
    return result


def verify_record(session, text, row, generate):
    if (
        not generate
        or row["stage"] != "INDIVIDUAL"
        or row["grade"] not in (None, "S")
        or session._release.subject_index.locate(text)
        or set(session._seen) != {0, 1}
    ):
        return
    base = row["individual"]
    pair = [session._seen[i][1] for i in range(2)]
    if (
        not all(isinstance(c, EvidenceLink) for c in pair)
        or any(x[0] != text for x in session._seen.values())
        or any(h["kind"] != "rule" and h["asset"] == pair[0].asset for h in base["hits"])
    ):
        return
    try:
        hit = session.binder(text, *pair)
        result = semantic._describe(
            dict(
                policy.report([*base["hits"], hit], base["category"]),
                classifier=base["classifier"],
                issues=[],
                prior_issues=base.get("issues", []),
            )
        )
        require(result["grade"] == "S", "NO_DOWNGRADE")
        row.update(grade="S", action="BLOCK", individual=result)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        base["coordinate_issue"] = str(error) if str(error).isupper() else "INVALID_EVIDENCE"
    return
