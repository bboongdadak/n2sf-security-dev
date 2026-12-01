from heapq import heapify, heappop, heappush

MASK_TOKEN = "[마스킹됨]"


def mask_prompt(prompt: str, targets: tuple[str, ...]) -> str | None:
    """Mask exact matches in the source text, merging overlapping spans."""
    if not isinstance(prompt, str) or not isinstance(targets, tuple) or not targets:
        return None
    if any(not isinstance(target, str) or not target.strip() for target in targets):
        return None

    # Keep only the next occurrence of each distinct target in the heap.
    matches: list[tuple[int, str]] = []
    for target in dict.fromkeys(targets):
        start = prompt.find(target)
        if start == -1:
            return None
        matches.append((start, target))
    heapify(matches)

    parts: list[str] = []
    masked_end = 0
    while matches:
        start, target = heappop(matches)
        if start >= masked_end:
            parts.append(prompt[masked_end:start])
            parts.append(MASK_TOKEN)
        masked_end = max(masked_end, start + len(target))

        next_start = prompt.find(target, start + 1)
        if next_start != -1:
            heappush(matches, (next_start, target))

    parts.append(prompt[masked_end:])
    masked = "".join(parts)
    return masked if masked != prompt else None
