"""Reconcile complementary fields without claiming agreement on disputed values."""

from . import input_evidence, semantic
from .records import align, bind_fields, candidates, inside, positions
from .source_proof import require


def bind_document(text, a, b):
    require(
        a is not b and a.asset == b.asset and a.person == b.person and a.person.isalpha(),
        "OWNER_OR_ASSET_CONFLICT",
    )
    item = semantic.policies()[0].asset(a.asset)
    require(
        item
        and item.domain == "scholarship"
        and item.baseline_grade.value == "S"
        and "person_linked" in item.required_facts,
        "OUT_OF_SCOPE",
    )
    links = {a.link, b.link}
    narrative = links <= {"DIRECT", "CONTINUATION"}
    identity = a.asset == "SCH-10"
    require(narrative or links in ({"PROXY"}, {"FORM"}, {"IDENTITY"}), "INCOMPATIBLE_LINKS")
    require(identity == (links == {"IDENTITY"}), "IDENTITY_LINK")
    pair = (a, b)
    (ra, x), (rb, y) = [candidates(text, c) for c in pair]
    common = (max(ra[0], rb[0]), min(ra[1], rb[1]))
    require(common[0] < common[1] and a.rival == b.rival, "NO_COMMON_SCOPE")
    if a.rival:
        require(
            links == {"PROXY"}
            and a.rival != a.person
            and len(positions(text, a.rival)) == 1
            and all(a.rival not in c.bridge for c in pair),
            "COMPETING_OWNER",
        )
    names = {"person", "value", "context"}
    names.update(k for k, v in input_evidence.EXTRA.items() if v in item.required_facts)
    require(names <= x.keys() and names <= y.keys(), "MISSING_POLICY_FIELDS")
    # Optional role evidence can disambiguate a second mention, never substitute a missing fact.
    if "student" in x and "student" in y:
        names.add("student")
    related = {k: align(x, y, k) for k in sorted(names - {"context", "person"})}
    shared_owner = set(x["person"]) & set(y["person"])
    require(shared_owner, "NO_SHARED_OWNER")
    if len(positions(text, a.person)) > 1 and not identity:
        # A duplicate must have an independent function in a cited field.
        # Report all occurrences, using the unembedded one as the primary reference.
        require(len(shared_owner) == len(positions(text, a.person)) == 2, "MULTIPLE_OWNERS")
        support = ["record"] if "record" in related else ["student"] if "student" in related else []

        def attached(p, span, key):
            if inside(p, span):
                return True
            return (
                key == "student"
                and span[1] <= p[0]
                and not text[span[1] : p[0]].strip()
                and "\n" not in text[span[1] : p[0]]
            )

        embedded = {
            p
            for p in shared_owner
            if any(all(attached(p, span, k) for span in related[k]) for k in support)
        }
        require(len(embedded) == 1, "AMBIGUOUS_OWNER")
        (owner,) = shared_owner - embedded
        require(all(len(positions(text, c.value)) == 1 for c in pair), "AMBIGUOUS_FACT")
    else:
        require(len(shared_owner) == 1, "AMBIGUOUS_OWNER")
        (owner,) = shared_owner
    related["person"] = owner, owner
    try:
        related["context"] = align(x, y, "context")
    except ValueError:
        # Different type citations must independently point to ONE exact value,
        # owner and role within two nested evidence windows.
        require(
            narrative
            and not a.rival
            and "student" in related
            and len(positions(text, a.person)) == len(positions(text, a.value)) == 1
            and a.value == b.value
            and (inside(ra, rb) or inside(rb, ra))
            and len(x["context"]) == len(y["context"]) == 1
            and any(inside(related["value"][i], m["context"][0]) for i, m in enumerate((x, y))),
            "NO_SHARED_TYPE",
        )
        related["context"] = x["context"][0], y["context"][0]
    if not identity:
        require(
            any(
                semantic._apart(related["context"][i], related["value"][i])
                or any(c.isalpha() for c in r.context.replace(r.value, ""))
                for i, r in enumerate(pair)
            ),
            "NO_SEPARATE_TYPE",
        )
    proofs = []
    for i, c in enumerate(pair):
        spans = {k: r[i] for k, r in related.items()}
        value = spans["value"]
        require(
            any(t.isalpha() for t in c.context.replace(c.person, ""))
            and c.value != c.context
            and any(t.isalnum() for t in c.value),
            "EMPTY_FACT",
        )
        if "student" in names:
            role = spans["student"]
            require(
                semantic._student_scope(text, owner, [role])
                and any(t.isalpha() for t in c.student.replace(c.person, ""))
                and (identity or semantic._apart(role, value)),
                "MISSING_ROLE",
            )
        if identity:
            require(
                c.identity == "STUDENT"
                and owner == value
                and inside(owner, spans["student"])
                and inside(owner, spans["context"])
                and inside(spans["student"], spans["context"]),
                "UNVERIFIED_IDENTITY",
            )
        else:
            require(
                all(semantic._apart(p, value) for p in shared_owner)
                and len(positions(text, c.value)) == 1
                and len(positions(text, c.context)) == 1,
                "AMBIGUOUS_FACT",
            )
        if "record" in names:
            require(
                c.record not in (c.value, c.context, c.person, c.student)
                and any(t.isalpha() for t in c.record.replace(c.person, ""))
                and len(positions(text, c.record)) == 1,
                "NO_COMPLETION",
            )
        if a.rival:
            require(
                "record" in names
                and inside(owner, common)
                and any(inside(p, spans["record"]) for p in shared_owner),
                "UNBOUND_PROXY",
            )
        hit, missing = input_evidence._check(text, c, item, spans)
        require(hit and not missing, "MISSING_POLICY_FACTS")
        proofs.append(hit)
    same = a.value == b.value
    result = proofs[0].copy()
    if not same:
        result.update(span=common, quote=text[common[0] : common[1]])
        result.pop("citations", None)
    result.update(
        reason="DOCUMENT_FIELDS",
        review_required=True,
        exact_value_agreement=same,
        owner_occurrences=sorted(shared_owner),
        evidence=[
            dict(link=c.link, region=r, spans=h["citations"], rival=c.rival)
            for c, r, h in zip(pair, (ra, rb), proofs, strict=True)
        ],
    )
    return result


def verify_fields(text, a, b):
    try:
        return bind_fields(text, a, b)
    except ValueError:
        return bind_document(text, a, b)


def bind_composite(text, a, b):
    require(
        a is not b
        and a.link == b.link == "FORM"
        and not (a.rival or b.rival)
        and a.asset == b.asset
        and a.person == b.person
        and a.person.isalpha()
        and a.value == b.value
        and a.value != a.person,
        "FORM_DISAGREEMENT",
    )
    item = semantic.policies()[0].asset(a.asset)
    require(
        item
        and item.domain == "scholarship"
        and item.baseline_grade.value == "S"
        and "person_linked" in item.required_facts
        and "student_context_verified" in item.required_facts,
        "FORM_POLICY",
    )
    (ra, x), (rb, y) = [candidates(text, c) for c in (a, b)]
    require(inside(ra, rb) or inside(rb, ra), "FORM_SCOPE")
    require(len(positions(text, a.person)) == len(positions(text, a.value)) == 1, "AMBIGUOUS_FORM")
    fields = {"person", "value"}
    fields.update(k for k, v in input_evidence.EXTRA.items() if v in item.required_facts)
    require(
        fields <= x.keys()
        and fields <= y.keys()
        and len(x.get("context", ())) == len(y.get("context", ())) == 1,
        "FORM_INCOMPLETE",
    )
    agreed = {k: align(x, y, k) for k in sorted(fields)}
    who = agreed["person"][0]
    val = agreed["value"][0]
    require(inside(who, val) and len(a.value.splitlines()) == 1, "OWNER_NOT_FIELD")
    # Remove the entire name. A fragment of a word on either side is not a column.
    require(
        (who[0] == val[0] or not text[who[0] - 1].isalnum())
        and (who[1] == val[1] or not text[who[1]].isalnum()),
        "CLIPPED_NAME",
    )
    payload = {i for i in range(*val) if not who[0] <= i < who[1] and text[i].isalnum()}
    require(
        payload and any(any(i in range(*m["context"][0]) for i in payload) for m in (x, y)),
        "NO_TYPED_PAYLOAD",
    )
    proofs = []
    for i, (c, m) in enumerate(((a, x), (b, y))):
        spans = {k: pair[i] for k, pair in agreed.items()}
        spans["context"] = m["context"][0]
        role = spans["student"]
        require(
            c.context not in (c.value, c.person, c.student)
            and any(ch.isalpha() for ch in c.context.replace(c.person, "").replace(c.student, ""))
            and semantic._apart(role, val)
            and semantic._student_scope(text, who, [role])
            and len(positions(text, c.student)) == 1
            and not text[min(role[0], val[0]) : max(role[1], val[1])].splitlines()[1:],
            "MISSING_DISTINCT_ROLE",
        )
        if "record" in fields:
            require(
                c.record not in (c.context, c.person, c.student, c.value)
                and semantic._apart(spans["record"], val),
                "MISSING_RECORD",
            )
        hit, missing = input_evidence._check(text, c, item, spans)
        require(hit and not missing, "MISSING_POLICY_FACTS")
        proofs.append(hit)
    result = proofs[0].copy()
    result.update(
        reason="COMPOSITE_FIELD",
        exact_value_agreement=True,
        review_required=True,
        evidence=[
            dict(link="FORM", region=r, spans=h["citations"], rival="")
            for r, h in zip((ra, rb), proofs, strict=True)
        ],
    )
    return result


def verified_record(text, a, b):
    try:
        return verify_fields(text, a, b)
    except ValueError:
        return bind_composite(text, a, b)


def overlap(a, b):
    return max(a[0], b[0]), min(a[1], b[1])


def shared_content(text, a, b):
    lo, hi = overlap(a, b)
    return lo < hi and any(t.isalnum() for t in text[lo:hi])


def complementary_records(text, pair, rows, facts, owners):
    """An entry and an independent completion citation must identify one document."""
    a, b = pair
    if (
        a.value != b.value
        or len(owners) != 1
        or len(positions(text, a.person)) != 1
        or any(len(positions(text, c.record)) != 1 for c in pair)
    ):
        return False
    who = owners[0]
    for i in (0, 1):
        j = 1 - i
        entry, check = facts[i]["record"], facts[j]["record"]
        narrow, wide = rows[i][0], rows[j][0]
        if not (
            inside(who, entry)
            and inside(narrow, wide)
            and semantic._apart(narrow, check)
            and semantic._apart(entry, facts[i]["value"])
        ):
            continue
        if any(not semantic._apart(r["context"], r["record"]) for r in facts):
            continue
        if any(c.rival and c.rival in c.record for c in pair):
            continue
        if not all(any(ch.isalpha() for ch in c.record.replace(c.person, "")) for c in pair):
            continue
        if any(not line.strip() for line in text[wide[0] : wide[1]].splitlines()):
            continue
        return True
    return False


def protect_record(text, a, b, *, complementary=False):
    """Keep multiple mentions as a set. Do not assert a unique event or exact value."""
    require(
        a is not b
        and a.person == b.person
        and a.person.isalpha()
        and a.asset == b.asset
        and a.asset != "SCH-10"
        and a.rival == b.rival,
        "CONTESTED_SUBJECT",
    )
    pair = a, b
    links = {c.link for c in pair}
    require(
        links <= {"DIRECT", "CONTINUATION"} or links in ({"PROXY"}, {"FORM"}), "CONTESTED_EVENT"
    )
    item = semantic.policies()[0].asset(a.asset)
    require(
        item
        and item.domain == "scholarship"
        and item.baseline_grade.value == "S"
        and "person_linked" in item.required_facts,
        "UNSUPPORTED",
    )
    rows = [candidates(text, c) for c in pair]
    region = overlap(rows[0][0], rows[1][0])
    owners = sorted(set(rows[0][1]["person"]) & set(rows[1][1]["person"]))
    require(owners, "NO_SHARED_OWNER")
    needed = {"context", "value"}
    needed.update(k for k, flag in input_evidence.EXTRA.items() if flag in item.required_facts)
    facts = []
    for i, (_, m) in enumerate(rows):
        c = pair[i]
        require(needed <= m.keys(), "MISSING_REQUIRED_FIELD")
        if "student" in needed and len(m.get("student", ())) > 1:
            # Keep a repeated role only if one occurrence is cited inside the
            # type cue, and the others are adjacent to the very same subject.
            typed = [r for r in m["student"] if any(inside(r, k) for k in m["context"])]
            for r in m["student"]:
                if r in typed:
                    continue
                require(
                    any(
                        (p[1] <= r[0] and not text[p[1] : r[0]].strip())
                        or (r[1] <= p[0] and not text[r[1] : p[0]].strip())
                        for p in owners
                    ),
                    "OTHER_ROLE",
                )
            m["student"] = typed
        require(all(k in m and len(m[k]) == 1 for k in needed), "UNRESOLVED_FIELD")
        spans = {k: m[k][0] for k in sorted(needed)}
        require(
            len(positions(text, c.value)) == 1
            and len(positions(text, c.context)) == 1
            and c.context != c.value
            and any(ch.isalpha() for ch in c.context.replace(c.person, ""))
            and any(ch.isalnum() for ch in c.value.replace(c.person, ""))
            and all(semantic._apart(p, spans["value"]) for p in m["person"]),
            "UNVERIFIED_PAYLOAD",
        )
        if "student" in needed:
            require(
                any(ch.isalpha() for ch in c.student.replace(c.person, ""))
                and c.student not in (c.value, c.person)
                and all(semantic._apart(p, spans["student"]) for p in m["person"]),
                "UNVERIFIED_ROLE",
            )
        if "record" in needed:
            require(
                c.record not in (c.student, c.context, c.person, c.value)
                and any(ch.isalpha() for ch in c.record.replace(c.person, "").replace(c.value, "")),
                "UNVERIFIED_RECORD",
            )
        facts.append(spans)
    x, y = facts
    # Preserve the meaning of the pair of evidence fields even when a form's
    # two columns were cited in opposite directions by the readers.
    direct = all(shared_content(text, x[k], y[k]) for k in ("context", "value"))
    inverse = (
        links == {"FORM"}
        and not a.rival
        and all(inside(v, u) for u, v in ((x["context"], y["value"]), (y["context"], x["value"])))
        and all(semantic._apart(row["context"], row["value"]) for row in facts)
    )
    if len(owners) > 1:
        require(
            all("student" in m or "record" in m for _, m in rows) and a.rival,
            "UNANCHORED_REPETITION",
        )
    require(inverse or a.rival, "NO_COMPETING_ROLES")
    require(direct or inverse, "INCOMPATIBLE_PROPOSITIONS")
    if direct:
        require(inside(x["value"], y["value"]) or inside(y["value"], x["value"]), "VALUE_CONFLICT")

    for k in needed - {"context", "value"}:
        require(
            shared_content(text, x[k], y[k])
            or (
                complementary
                and k == "record"
                and direct
                and complementary_records(text, pair, rows, facts, owners)
            )
            or (
                k == "student"
                and a.value == b.value
                and all(
                    inside(r[k], r["context"])
                    or inside(
                        r[k],
                        (min(r["context"][0], r["value"][0]), max(r["context"][1], r["value"][1])),
                    )
                    for r in facts
                )
            ),
            "CONFLICTING_SUPPORT",
        )
    if a.rival:
        require(
            a.rival.isalpha() and a.rival not in a.person and a.person not in a.rival,
            "CONTESTED_SUBJECT",
        )
        # A second name may be part of a relationship field in the verified
        # record. Otherwise it may not intervene between the fact and all owners.
        for c, r in zip(pair, facts, strict=True):
            for other in positions(text, a.rival):
                if inside(other, r["value"]):
                    require(
                        "record" in r
                        and inside(other, r["record"])
                        and any(t.isalpha() for t in c.value.replace(c.rival, "")),
                        "COMPETING_BENEFICIARY",
                    )
                else:
                    require(
                        all(semantic._apart(other, p) for p in r.values())
                        and any(
                            not inside(other, (min(w[0], r["value"][0]), max(w[1], r["value"][1])))
                            for w in owners
                        ),
                        "INTERVENING_PERSON",
                    )
    # A single position is not required for classification. Verify the policy
    # for each alternative and never present a selected occurrence as fact.
    checks = []
    for c, r in zip(pair, facts, strict=True):
        for who in owners:
            hit, missing = input_evidence._check(text, c, item, dict(r, person=who))
            require(hit and not missing, "MISSING_POLICY_FACTS")
        checks.append(hit)
    out = checks[0].copy()
    out.pop("citations", None)
    out.update(
        reason="PROTECTED_RECORD",
        span=region,
        quote=text[slice(*region)],
        identity=owners[0] if len(owners) == 1 else None,
        owner_occurrences=owners,
        exact_value_agreement=False,
        review_required=True,
        evidence=[
            dict(link=c.link, region=data[0], spans=spans, owners=owners, rival=c.rival)
            for c, data, spans in zip(pair, rows, facts, strict=True)
        ],
    )
    return out


def resolve(text, a, b, *, complementary=True):
    try:
        return verified_record(text, a, b)
    except ValueError:
        return protect_record(text, a, b, complementary=complementary)


def bind_single_fact(text, a, b):
    """Validate a shared positive proposition, preserving peripheral actor citations."""
    require(
        a is not b
        and a.asset == b.asset
        and a.person == b.person
        and a.person.isalpha()
        and a.asset != "SCH-10"
        and a.value == b.value
        and a.link == b.link
        and a.link not in {"IDENTITY", "LEGACY", "RECORD"},
        "DIFFERENT_PROPOSITIONS",
    )
    item = semantic.policies()[0].asset(a.asset)
    require(
        item
        and item.domain == "scholarship"
        and item.baseline_grade.value == "S"
        and "person_linked" in item.required_facts,
        "SCOPED_S_ONLY",
    )
    pair = a, b
    rows = [candidates(text, c) for c in pair]
    needed = {"value", "context", "person", "student"} | {
        name for name, f in input_evidence.EXTRA.items() if f in item.required_facts
    }
    require(
        all(
            needed <= fields.keys() and all(len(fields[k]) == 1 for k in needed)
            for _, fields in rows
        ),
        "MISSING_OR_AMBIGUOUS",
    )
    require(len(positions(text, a.person)) == len(positions(text, a.value)) == 1, "MULTIPLE_FACTS")
    spans = [{k: m[k][0] for k in sorted(needed)} for _, m in rows]
    x, y = spans
    require(all(shared_content(text, x[k], y[k]) for k in needed), "DISJOINT_FIELDS")
    lo = min(r[0] for r, _ in rows)
    hi = max(r[1] for r, _ in rows)
    rivals = {c.rival for c in pair if c.rival}
    require(len(rivals) <= 1, "COMPETING_OWNERS")
    for rival in rivals:
        require(
            rival.isalpha()
            and rival not in a.person
            and a.person not in rival
            and all(semantic._apart(p, (lo, hi)) for p in positions(text, rival)),
            "RIVAL_IN_EVIDENCE",
        )
    require(
        any(
            any(ch.isalpha() for ch in c.context.replace(c.value, "").replace(c.person, ""))
            for c in pair
        ),
        "NO_INDEPENDENT_TYPE_CUE",
    )
    checks = []
    for c, m in zip(pair, spans, strict=True):
        require(
            semantic._apart(m["value"], m["person"])
            and semantic._apart(m["value"], m["student"])
            and any(ch.isalpha() for ch in c.context.replace(c.person, ""))
            and any(ch.isalpha() for ch in c.student.replace(c.person, ""))
            and any(ch.isalnum() for ch in c.value)
            and c.context != c.student,
            "UNBOUND_FACT",
        )
        if "record" in needed:
            require(
                c.record not in (c.person, c.student, c.value, c.context)
                and any(ch.isalpha() for ch in c.record.replace(c.person, "").replace(c.value, "")),
                "EMPTY_RECORD",
            )
        hit, missing = input_evidence._check(text, c, item, m)
        require(hit and not missing, "MISSING_POLICY_FACTS")
        checks.append(hit)
    result = checks[0].copy()
    result.update(
        reason="COMMON_FACT",
        review_required=True,
        exact_value_agreement=True,
        evidence=[
            dict(link=c.link, region=row[0], spans=m, rival=c.rival)
            for c, row, m in zip(pair, rows, spans, strict=True)
        ],
    )
    return result


def validated_fact(text, a, b):
    try:
        return resolve(text, a, b)
    except ValueError:
        return bind_single_fact(text, a, b)


def supporting_context(text, a, b):
    """The same fact can have independent status citations in a record and its context."""
    require(
        a is not b
        and a.person == b.person
        and a.person.isalpha()
        and a.asset == b.asset
        and not a.rival
        and not b.rival
        and a.link == b.link
        and a.link in {"DIRECT", "CONTINUATION", "FORM"}
        and len(positions(text, a.person)) == 1,
        "CONTESTED_SUBJECT",
    )
    item = semantic.policies()[0].asset(a.asset)
    require(
        item
        and item.domain == "scholarship"
        and item.baseline_grade.value == "S"
        and {"student_context_verified", "person_linked"} == set(item.required_facts)
        and a.asset != "SCH-10",
        "UNSUPPORTED_REQUIREMENTS",
    )
    pair = a, b
    rows = [candidates(text, c) for c in pair]
    keys = ("person", "student", "value", "context")
    require(all(all(len(m.get(k, ())) == 1 for k in keys) for _, m in rows), "UNRESOLVED_FIELDS")
    spans = [{k: m[k][0] for k in keys} for _, m in rows]
    x, y = spans
    require(
        all(shared_content(text, x[k], y[k]) for k in ("person", "context", "value"))
        and (inside(x["value"], y["value"]) or inside(y["value"], x["value"])),
        "MISMATCHED_PROPOSITION",
    )
    require(
        any(inside(s["student"], s["context"]) for s in spans)
        and any(semantic._apart(s["student"], s["value"]) for s in spans),
        "NO_COMPLEMENTARY_STATUS",
    )
    hits = []
    for c, s in zip(pair, spans, strict=True):
        require(
            all(len(positions(text, getattr(c, k))) == 1 for k in keys)
            and all(semantic._apart(s["person"], s[k]) for k in ("student", "value"))
            and any(t.isalpha() for t in c.student)
            and c.student != c.value
            and any(t.isalnum() for t in c.value.replace(c.student, ""))
            and c.context != c.value,
            "INCOMPLETE_FACT",
        )
        hit, missing = input_evidence._check(text, c, item, s)
        require(hit and not missing, "MISSING_POLICY_FACTS")
        hits.append(hit)
    lo = min(r[0] for r, _ in rows)
    hi = max(r[1] for r, _ in rows)
    out = hits[0].copy()
    out.pop("citations", None)
    out.update(
        quote=text[lo:hi],
        span=(lo, hi),
        reason="COMPLEMENTARY_STATUS",
        review_required=True,
        exact_value_agreement=False,
        evidence=[
            dict(link=c.link, region=r[0], spans=m, rival="")
            for c, r, m in zip(pair, rows, spans, strict=True)
        ],
    )
    return out


def verify_claim(text, a, b):
    try:
        return validated_fact(text, a, b)
    except ValueError:
        return supporting_context(text, a, b)
