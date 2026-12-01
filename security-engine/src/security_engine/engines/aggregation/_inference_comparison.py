"""Compare independently obtained conclusions and direct witnesses across evidence views."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID

from security_engine.core.models import IdentityLink, LiteralValue

from ._graph_projection import claim_key
from ._inference_models import InferenceArgument
from ._inference_search import (
    Application,
    ArgumentKey,
    FactKey,
    Interval,
    Mode,
    SearchResults,
    ViewIndex,
    _interval,
    terms,
)

type ProjectedArgument = tuple[frozenset[UUID], str | None] | LiteralValue


@dataclass(frozen=True, slots=True)
class Support:
    application: Application | None = None
    alignment: tuple[IdentityLink, ...] = ()
    uncertain: bool = False


class Comparison:
    def __init__(self, independent: ViewIndex, derived: SearchResults, combined: ViewIndex) -> None:
        self.index = independent
        self.combined = combined
        self.ids = defaultdict(set)
        self.derived = defaultdict(list)
        independent.budget.take(len(independent.ids))
        for ref, entity in independent.ids.items():
            self.ids[entity].add(combined.ids[ref])
        for mode, facts in derived.groups.items():
            for key, alternatives in facts.items():
                independent.budget.take()
                projected = self._project(key[1])
                self.derived[key[0]].append((mode, projected, key[2], alternatives.examples[0]))

    def _project(self, arguments: tuple[ArgumentKey, ...]) -> tuple[ProjectedArgument, ...]:
        return tuple(
            item if isinstance(item, LiteralValue) else (frozenset(self.ids[item[0]]), item[1])
            for item in arguments
        )

    def _direct(self, key: FactKey) -> Iterator[tuple[tuple[ProjectedArgument, ...], Application]]:
        predicate, target, _ = key
        if len(target) != 2:
            return
        for claim in self.index.positives.get(predicate, ()):
            self.index.budget.take()
            projected, arguments = [], []
            mention = None
            for term, expected in zip(terms(claim), target, strict=True):
                if isinstance(term, LiteralValue):
                    projected.append(term)
                    arguments.append(InferenceArgument(literal=term))
                    continue
                alias = expected[1] if not isinstance(expected, LiteralValue) else None
                if alias is not None:
                    mention = self.index.mention_for(term, alias)
                    if mention is None:
                        break
                projected.append((self.index.ids[term.local_key], alias))
                arguments.append(InferenceArgument(entity=term, alias=alias))
            if len(projected) != 2:
                continue
            validity = self.index.times.get(claim_key(claim))
            yield (
                self._project(tuple(projected)),
                Application(
                    predicate=predicate,
                    arguments=tuple(arguments),
                    rule_id="",
                    rule_version="",
                    claims=(claim,),
                    mention=mention,
                    validity=(validity,) if validity is not None else (),
                    interval=_interval(validity),
                ),
            )

    def _possible_alignment(
        self, old: tuple[InferenceArgument, ...], new: tuple[InferenceArgument, ...]
    ) -> bool:
        if len(old) != len(new):
            return False
        links = []
        for left, right in zip(old, new, strict=True):
            if left.literal is not None or right.literal is not None:
                if left.literal != right.literal:
                    return False
                continue
            if left.alias != right.alias:
                return False
            related = self.combined.connect(left.entity, right.entity)
            if related is None:
                return False
            links.extend(related)
        return self.combined.consistent(tuple(links), ())

    def find(self, key: FactKey, arguments: tuple[InferenceArgument, ...]) -> Support:
        predicate, wanted, interval = key
        uncertain = False
        for mode, projected, valid, app in self.derived.get(predicate, ()):
            self.index.budget.take()
            temporal = _temporal_match(valid, interval)
            if not temporal:
                continue
            matches, exact = _matches(projected, wanted)
            if mode is Mode.CONFIRMED and exact and temporal == 2:
                aligned = self.combined.align(app.arguments, arguments)
                if aligned is not None:
                    return Support(application=app, alignment=aligned)
            uncertain |= matches or self._possible_alignment(app.arguments, arguments)
        for projected, app in self._direct(key):
            temporal = _temporal_match(app.interval, interval)
            if not temporal:
                continue
            matches, exact = _matches(projected, wanted)
            if temporal == 2 and exact:
                aligned = self.combined.align(app.arguments, arguments)
                if aligned is not None:
                    mode, _, _ = self.index.opposing(predicate, terms(app.claims[0]), interval)
                    if mode is Mode.CONFIRMED:
                        return Support(application=app, alignment=aligned)
            uncertain |= matches or self._possible_alignment(app.arguments, arguments)
        return Support(uncertain=uncertain)


def _matches(
    projected: tuple[ProjectedArgument, ...], wanted: tuple[ArgumentKey, ...]
) -> tuple[bool, bool]:
    if len(projected) != len(wanted):
        return False, False
    exact = True
    for available, desired in zip(projected, wanted, strict=True):
        if isinstance(available, LiteralValue) or isinstance(desired, LiteralValue):
            if available != desired:
                return False, False
            continue
        ids, alias = available
        if desired[0] not in ids or desired[1] != alias:
            return False, False
        exact &= len(ids) == 1
    return True, exact


def _temporal_match(available: Interval | None, wanted: Interval | None) -> int:
    if available is None or wanted is None:
        return 2 if available == wanted else 1
    if available[0] <= wanted[0] and available[1] >= wanted[1]:
        return 2
    return int(max(available[0], wanted[0]) < min(available[1], wanted[1]))
