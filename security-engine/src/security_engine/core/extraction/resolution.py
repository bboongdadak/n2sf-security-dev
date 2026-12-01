"""Resolve mention groups within one input using explicit, unambiguous links."""

import re
from collections import defaultdict
from uuid import UUID, uuid4

from security_engine.core.models import Entity, EntityMention, Identifier, SourceSpan

from .source import Document
from .vocabulary import EntityType

ALIAS_DECLARATION = re.compile(
    r"(?<![\w·-])(?P<formal>[\w·-]{1,100})[ \t]*"
    r"\([ \t]*이하[ \t]+(?P<alias>[\w·-]{1,100})[ \t]*\)"
)
ALIAS_MARKER = re.compile(r"\([ \t]*이하[ \t]+")
UNCERTAIN_DECLARATION = re.compile(
    r"""[?？“”‘’"'「」『』]|(?:가정|예시|가상의|가능성|아니|않|말자|여부|수도[ \t]+있)"""
    r"|(?<!\w)(?:만약(?:에)?|만일)(?!\w)"
    r"|(?:라면|라면은|다면|하면|인[ \t]+경우|할[ \t]+경우)(?!\w)"
)


def _alias_links(
    document: Document,
    mentions: dict[SourceSpan, EntityMention],
) -> tuple[dict[SourceSpan, SourceSpan], tuple[SourceSpan, ...]]:
    proposals: dict[str, list[tuple[SourceSpan, SourceSpan, SourceSpan, SourceSpan]]] = defaultdict(
        list
    )
    text = document.text
    for match in ALIAS_DECLARATION.finditer(text):
        formal_name, alias_name = match["formal"], match["alias"]
        if not all(any(char.isalpha() for char in name) for name in (formal_name, alias_name)):
            continue
        formal = document.span(*match.span("formal"))
        alias = document.span(*match.span("alias"))
        declaration = document.span(*match.span())
        proposals[alias_name].append((formal, alias, declaration, document.context(match.start())))

    # A nested or chained declaration can change what the surface alias denotes.
    context_counts = {
        context: len(ALIAS_MARKER.findall(text[context.start : context.end]))
        for context in dict.fromkeys(item[3] for pairs in proposals.values() for item in pairs)
    }
    uncertain_contexts = {
        context
        for context in context_counts
        if context_counts[context] != 1
        or UNCERTAIN_DECLARATION.search(text, context.start, context.end)
        or document.blocked(context.start, context.end)
    }
    links = {}
    unresolved = []
    for alias_name, pairs in proposals.items():
        for formal, alias, declaration, context in pairs:
            if (
                len(pairs) != 1
                or context in uncertain_contexts
                or text[formal.start : formal.end] == alias_name
                or formal not in mentions
                or alias not in mentions
                or mentions[formal].entity_type != mentions[alias].entity_type
            ):
                unresolved.append(declaration)
            else:
                links[alias] = formal
    return links, tuple(sorted(unresolved, key=lambda span: (span.start, span.end)))


def resolve(
    document: Document,
    types: dict[SourceSpan, EntityType],
    identifiers: dict[SourceSpan, set[str]],
) -> tuple[
    dict[SourceSpan, EntityMention],
    tuple[Entity, ...],
    dict[SourceSpan, UUID],
    tuple[SourceSpan, ...],
]:
    mentions = {
        span: EntityMention(mention_id=uuid4(), entity_type=kind.value, source_span=span)
        for span, kind in sorted(types.items(), key=lambda item: (item[0].start, item[0].end))
    }
    links, unresolved = _alias_links(document, mentions)
    groups: dict[SourceSpan, list[SourceSpan]] = defaultdict(list)
    for span in mentions:
        groups[links.get(span, span)].append(span)
    entities = []
    lookup = {}
    for start, spans in groups.items():
        ids = {value for span in spans for value in identifiers.get(span, ())}
        entity = Entity(
            entity_id=uuid4(),
            entity_type=mentions[start].entity_type,
            mention_ids=tuple(mentions[span].mention_id for span in spans),
            identifiers=tuple(
                Identifier(namespace="work_code", value=value) for value in sorted(ids)
            ),
        )
        entities.append(entity)
        lookup.update(dict.fromkeys(spans, entity.entity_id))
    return mentions, tuple(entities), lookup, unresolved
