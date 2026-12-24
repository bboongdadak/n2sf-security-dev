"""Scholarship review session and exact monetary settlement checks."""

from copy import copy
from dataclasses import asdict, dataclass
from types import MappingProxyType

from . import (
    alignment,
    claims,
    disclosure,
    events,
    frames,
    population,
    readings,
    records,
    scholarship,
    semantic,
    source_proof,
    statistics,
)
from .binding import verify_claim
from .codec import digest
from .flow import Session
from .scholarship import Archive, BoundAuthority
from .semantic import won
from .source_proof import require
from .statistics import Register, full_notice


@dataclass(frozen=True)
class Account:
    tariff: str
    role: str
    subject: str
    revisions: tuple


def accounts(records, pin, docs):
    require(type(records) is dict and digest(records) == pin, "STALE_ACCOUNTS")
    index = {d.identifier: d for d in docs if d.provenance == "host"}
    result = {}
    for ref, row in records.items():
        require(
            all(
                row.get(k) is True
                for k in (
                    "one_optional_award",
                    "exhaustive",
                    "unlimited_general",
                    "settled_only",
                    "unique_student",
                )
            ),
            "INCOMPLETE_TERMS",
        )
        require(
            all(type(row.get(k)) is str and row[k].strip() for k in ("role", "subject")),
            "MISSING_SUBJECT",
        )
        revisions = tuple(sorted(row["revisions"].items()))
        acct = Account(ref, row["role"], row["subject"], revisions)
        require(ref in row["revisions"] and len(revisions) > 1, "MISSING_SOURCE")
        for k, rev in revisions:
            doc = index.get(k)
            require(
                doc
                and k not in result
                and digest(doc.text) == rev
                and doc.asset == ("SCH-26" if k == ref else "SCH-28"),
                "INVALID_PUBLICATION",
            )
            if k == ref:
                require(
                    full_notice(doc.text, doc) and doc.text.count(acct.role) == 1, "UNBOUND_ROLE"
                )
            result[k] = acct
    return MappingProxyType(result)


def validate_amounts(text, reading, tariff, role):
    require(type(reading) in (list, tuple) and len(reading) == 4, "INVALID_READING")
    kind, label, quotes, clause = reading
    require(
        clause == text
        and kind in ({"TARIFF"} if tariff else {"EXACT", "BAND"})
        and label == (role if tariff else "")
        and type(quotes) in (list, tuple)
        and len(quotes) == {"TARIFF": 3, "EXACT": 1, "BAND": 2}[kind],
        "UNBOUND_MONEY",
    )
    spans = [semantic._span(text, q) for q in quotes]
    require(
        all(any(ch.isdecimal() for ch in q) for q in quotes)
        and all(semantic._apart(x, y) for i, x in enumerate(spans) for y in spans[:i])
        and all(
            not c.isnumeric() or any(lo <= i < hi for lo, hi in spans) for i, c in enumerate(text)
        ),
        "PARTIAL_VALUES",
    )
    values = tuple(won(q) for q in quotes)
    require(all(type(n) is int and n > 0 for n in values), "INVALID_BOUNDS")
    if tariff:
        role_end = semantic._span(text, role)[1]
        require(
            role_end <= spans[0][0]
            and not any(role_end <= lo < spans[0][0] for lo, _ in spans)
            and spans[1][0] < spans[2][0],
            "MISBOUND_TARIFF",
        )
    elif kind == "BAND":
        require(spans[0][0] < spans[1][0] and values[0] < values[1], "REVERSED_BAND")
    return kind, values


def alternatives(prices, limits, *, budget=50000):
    """Find a witness for each possible special-award state, using inclusive integer bounds."""
    special, u, v = prices
    require(
        len(limits) in {1, 2} and all(type(n) is int and n > 0 for n in (*prices, *limits)),
        "INVALID_INTEGER",
    )
    lo, hi = limits[0], limits[-1]
    require(lo <= hi, "INVALID_RANGE")
    large, small = max(u, v), min(u, v)
    require(hi // large + 1 <= budget, "SEARCH_LIMIT")
    possible = set()
    for used in (0, 1):
        lower = lo - used * special
        upper = hi - used * special
        for m in range(upper // large + 1):
            rem = lower - m * large
            n = max(0, (rem + small - 1) // small)
            if m * large + n * small <= upper:
                possible.add(used)
                break
    return frozenset(possible)


class SettlementSession(Session):
    """One user, destination and policy release. Only confirm() records delivery."""

    grammar = alignment.AdministrativeGrammar
    binder = staticmethod(verify_claim)
    proof = events.proof
    resolve_role = events.resolve_role
    assess_public = statistics.verify_public

    def __init__(
        self,
        release,
        reader_a,
        reader_b,
        *,
        archive,
        authority,
        hierarchy,
        comparisons,
        extractors,
        metric,
        attribution,
        appointments=(),
        reported=(),
    ):
        require(
            type(archive) is Archive
            and archive.release is release
            and archive.authority is authority,
            "STALE_ARCHIVE",
        )
        require(hierarchy.release is release, "UNBOUND_RELEASE")
        a, b = comparisons
        require(reader_a is not reader_b and a is not b, "INDEPENDENT_READERS_REQUIRED")
        context = source_proof.contextualize(release)
        bound = BoundAuthority(
            authority.approvals, authority.designations, authority.registry, archive.sources
        )
        super().__init__(release=context, semantic_public=True, authority=bound)
        self.hierarchy = copy(hierarchy)
        self.hierarchy.release = context
        self.records = readings.directory(self._sources, appointments)
        self._release = archive.typed
        self._sources = (*self._sources, *archive.sources)
        self._stats = {doc.identifier: doc for doc in archive.sources}
        self.reported = frozenset(reported)
        self.channels = (reader_a, reader_b)
        self.extractors = extractors
        self.metric = metric
        self.attribution = attribution
        self._seen = {}
        self.comparisons = tuple(self._track(i, frames.enrich(f)) for i, f in enumerate((a, b)))
        self._evidence = {}
        self._anchors = {}
        self._verified = {}
        self.register = None
        self.denominators = ()
        self._accounts = None

    def _track(self, index, read):
        def compare(text):
            result = read(text)
            self._seen[index] = text, result
            return result

        return compare

    def review(self, text):
        """Check the original and enrich an existing block without sending anything."""
        with self._lock:
            row = self.check_original(text, generate=self.channels[0])
            if row["stage"] == "INDIVIDUAL" and row["grade"] == "S":
                claims.attach_protected_facts(self, text, row)
                readings.attach_owner(self, text, row)
            return row

    def _review_individual(self, text, base, generate, captured, audit):
        return scholarship.review_individual(self, text, base, generate, captured, audit)

    def _inspect(self, text, generate, captured=None, *, audit=None):
        # Keep evidence only for acknowledged submissions in this session.
        self._seen.clear()
        keep = {
            disclosure.bind(t, d) for t, d in zip(self._sent, self._publications, strict=True) if d
        }
        for cache in (self._anchors, self._verified, self._evidence):
            for key in cache.keys() - keep:
                del cache[key]

        row, pending, facts = super()._inspect(text, generate, captured, audit=audit)
        if row["action"] != "ALLOW":
            for key in self._evidence.keys() - keep:
                del self._evidence[key]
        population.annotate_membership(self, text, row)
        if row["action"] != "ALLOW":
            for key in self._verified.keys() - self._evidence.keys():
                del self._verified[key]
        source_proof.annotate_entity(text, row, self.hierarchy, self._sources, self.records)
        alignment.annotate_collective(self, text, row)
        span = self._release.subject_index.locate(text)
        if span:
            row["individual"]["collective_evidence"] = asdict(span)
        records.attach_record(self, text, row, generate)
        records.verify_record(self, text, row, generate)
        return row, pending, facts

    def set_accounts(self, records, pin, readers):
        require(
            self._accounts is None
            and len(readers) == 2
            and readers[0] is not readers[1]
            and not self.history,
            "ACCOUNT_CONFIG",
        )
        self._accounts = accounts(records, pin, self._sources)
        self._finance = tuple(readers)

    def configure(self, register, readers):
        require(
            self.register is None and isinstance(register, Register) and len(readers) == 2,
            "INVALID_CHANNEL",
        )
        self.register = register
        self.count_readers = tuple(readers)

    def _review_history(self, lines, docs, fields, generate):
        if not self._accounts or not any(d and d.identifier in self._stats for d in docs):
            return statistics.review_history(self, lines, docs, fields, generate)
        try:
            require(len(lines) == len(docs) == 2 and all(docs) and not fields, "UNRESOLVED_SCOPE")
            (i,) = [i for i, d in enumerate(docs) if d.identifier in self._stats]
            j = 1 - i
            ref = docs[i].identifier
            acct = self._accounts.get(ref)
            require(
                acct
                and self._stats[ref] == docs[i]
                and all(
                    t == d.text and d.provenance == "host" for t, d in zip(lines, docs, strict=True)
                ),
                "UNBOUND_SETTLEMENT",
            )
            require(full_notice(lines[j], docs[j]), "MISSING_NOTICE")
            reviews = [read(tuple(lines)) for read in self._finance]
            require(
                reviews[0] is not reviews[1]
                and all(len(rev) == 2 and len(rev[1]) == 2 for rev in reviews),
                "INCOMPLETE_REVIEW",
            )
            votes = [rev[0] for rev in reviews]
            if docs[j].identifier != acct.tariff:
                # Disjoint closed procedure only. Still require normal history and policy checks.
                require(
                    docs[j].asset == "SCH-24"
                    and votes == ["O", "O"]
                    and acct.role not in lines[j]
                    and docs[j].identifier not in self._accounts
                    and all(rev[1][j] is None for rev in reviews),
                    "UNVERIFIED_SEPARATION",
                )
                return alignment.review_history(self, lines, docs, fields, generate)
            facts = {}
            for pos in (j, i):
                require(
                    dict(acct.revisions)[docs[pos].identifier] == digest(lines[pos]),
                    "STALE_ACCOUNT",
                )
                a, b = (r[1][pos] for r in reviews)
                require(a is not b, "MISSING_INDEPENDENT_READING")
                left = validate_amounts(lines[pos], a, pos == j, acct.role)
                right = validate_amounts(lines[pos], b, pos == j, acct.role)
                require(left == right, "AMOUNT_DISAGREEMENT")
                facts[pos] = left[1]
            options = alternatives(facts[j], facts[i])
            require(options, "INCONSISTENT_SETTLEMENT")
            require(options == {1}, "ALTERNATIVE_ALLOCATION")
            require(votes == ["S", "S"], "DISAGREEMENT")
            verified = frozenset(
                {
                    "asset_type_verified",
                    "source_evidence_verified",
                    "content_present",
                    "person_linked",
                    "student_context_verified",
                }
            )
            result = semantic.assess_verified_asset(
                self._release.pair[0], "SCH-19", verified, profile="baseline"
            )
            require(
                result.recommended_grade and result.recommended_grade.value == "S",
                "UNVERIFIED_POLICY",
            )
            signal = dict(
                asset="SCH-19",
                grade="S",
                reason="NECESSARY_PAYMENT",
                refs=[j + 1, i + 1],
                checked=sorted(verified),
                subjects=[acct.subject],
                outcome="PAID",
                evidence=dict(
                    role=acct.role,
                    special_won=facts[j][0],
                    ordinary_won=facts[j][1:],
                    total_won=facts[i],
                    source_ids=[docs[j].identifier, ref],
                ),
            )
            return [signal], [], self._reviewed | {digest(lines)}
        except (TypeError, AttributeError, IndexError, KeyError, ValueError) as err:
            return [], [str(err) if str(err).isupper() else "UNVERIFIED_SETTLEMENT"], self._reviewed
