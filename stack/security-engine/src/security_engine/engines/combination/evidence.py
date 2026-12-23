"""Structural checks on reviewer citations, independent of the source language."""

import re
from collections import defaultdict

from .prompts import project


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def positions(text, word):
    return [m.start() for m in re.finditer(re.escape(word), text)]


def quoted(line, word, proof):
    text = proof.replace("_", " ")
    require(text and line.count(text) == 1 and text.count(word) == 1, "AMBIGUOUS_QUOTE")
    pos = line.index(text) + text.index(word)
    require(pos in positions(line, word), "QUOTE_OFFSET")
    return pos


def number(text, limit):
    require(
        text.isascii() and text.isdigit() and 0 < len(text) <= 5 and 1 <= int(text) <= limit,
        "INDEX",
    )
    return int(text)


def parse_line(lines, role, f):
    require(len(f) == (8 if role == "a" else 9), "FORMAT")
    n = number(f[1], len(lines))
    k, v = (x.replace("_", " ") for x in f[2:4])
    require(k.strip() and v.strip(), "EMPTY")
    s = lines[n - 1]
    index, sep, indicator = f.pop().partition(":")
    require(sep, "FIELD_REF")
    m = number(index, len(lines))
    attr = lines[m - 1]

    def actor(z):
        return any(z in line for line in lines)

    if role == "a":
        person, trace, proof = f[4:]
        require(person == "-" or actor(person), "ACTOR")
        require(
            len(trace) == len(lines) and set(trace) <= set("IFXPU.") and trace[n - 1] in "FXPU",
            "TIMELINE",
        )
        effect = max(i for i, c in enumerate(trace, 1) if c in "FXPU")
        state = trace[effect - 1] == "F"
        y = quoted(s, v, proof)
        x = quoted(attr, k, indicator)
        ordinal = positions(s, v).index(y) + 1
        row = {"person": person, "state": state, "effect": effect, "trace": trace, "proof": proof}
    else:
        people, status, stamp, rank = f[4:]
        ids = people.split(",")
        known = {z for z in ids if z not in ("-", "?") and z and actor(z)}
        require(
            len(set(ids)) == len(ids) and all(z in known or z in ("-", "?") for z in ids), "ALIAS"
        )
        require(status in ("Y", "N"), "FORMAT")
        effect = number(stamp, len(lines))
        vv = positions(s, v)
        ordinal = number(rank, len(vv))
        y = vv[ordinal - 1]
        kk = positions(attr, k)
        x = kk[number(indicator, len(kk)) - 1]
        person = ids[0] if len(ids) == 1 and status == "Y" and ids[0] in known else "-"
        row = {
            "person": person,
            "state": status == "Y",
            "effect": effect,
            "candidates": ids,
        }
    row.update(field_line=m, field_offset=x, value_offset=y)
    return (n, k, v, ordinal), row


def combine(lines, key, a, b, *, identity_in_value=False):
    n, k, v, ordinal = key
    person = a["person"]
    require(a["state"] and b["state"], "NOT_EFFECTIVE")
    require(len(b["candidates"]) == 1 and b["person"] != "-", "ALTERNATIVE_OR_UNKNOWN")
    require(person == b["person"], "PERSON_DISAGREEMENT")
    require(b["effect"] >= n and a["trace"][b["effect"] - 1] in "F.I", "EFFECT_DISAGREEMENT")
    last_veto = max([0] + [i for i, c in enumerate(a["trace"], 1) if c in "XUP"])
    require(min(a["effect"], b["effect"]) > last_veto, "UNRESOLVED_VETO")
    support = [
        i
        for i, (s, c) in enumerate(zip(lines, a["trace"], strict=True), 1)
        if i != n and c == "I" and person in s
    ]
    if identity_in_value and a["field_line"] != n and a["trace"][a["field_line"] - 1] == "I":
        require(person in lines[n - 1], "MISSING_IDENTITY")
        support = [n]
    require(support, "MISSING_IDENTITY")
    m, x, y = a["field_line"], a["field_offset"], a["value_offset"]
    require((m, x) == (b["field_line"], b["field_offset"]), "FIELD_DISAGREEMENT")
    require(m != n or x + len(k) <= y or y + len(v) <= x, "OVERLAP")
    require(not (v[0].isdigit() and y and lines[n - 1][y - 1].isdigit()), "PARTIAL_NUMBER")
    return {
        "person": person,
        "key": [n, k, v],
        "field_line": m,
        "positions": [x, y],
        "occurrence": ordinal,
        "assurance": "REVIEW_REQUIRED",
        "identity": support,
        "decision": [a["effect"], b["effect"]],
        "quote": a["proof"].replace("_", " "),
        "effects": [
            a["trace"],
            "".join("A" if i == b["effect"] else "." for i in range(1, len(lines) + 1)),
        ],
    }


def span(lines, line_no, start, word):
    require(
        1 <= line_no <= len(lines)
        and start >= 0
        and word
        and lines[line_no - 1][start : start + len(word)] == word,
        "SOURCE",
    )
    return {"ref": f"문장{line_no}", "span": [start, start + len(word)], "quote": word}


def amount_witness(lines, role, fields):
    if fields[-1] == "WORDS":
        fields.pop()
        return {"kind": "words"}
    if fields[-3] != "UNIT":
        return None
    spec, unit = fields[-2:]
    del fields[-3:]
    line_id, sep, proof = spec.partition(":")
    require(sep and unit.endswith("원"), "UNIT")
    line_no = number(line_id, len(lines))
    line = lines[line_no - 1]
    if role == "a":
        offset = quoted(line, unit, proof)
    else:
        offsets = positions(line, unit)
        offset = offsets[number(proof, len(offsets)) - 1]
    return {"kind": "separate", "source": span(lines, line_no, offset, unit), "line": line_no}


def read_role(packet, role, errors):
    lines = packet["lines"]
    receipt = project(lines, role, packet["revision"])[0]
    raw = packet["answers"][role]
    require(
        type(raw) is str and raw.strip() and len(raw) <= 65536 and len(raw.splitlines()) <= 256,
        "FORMAT",
    )
    rows = defaultdict(list)
    records = raw.strip().splitlines()
    for line in records:
        fields = line.split()
        require(fields and fields[0] == receipt, "STALE_OR_WRONG_ROLE")
        if fields[1:] == ["NONE"]:
            require(len(records) == 1, "MIXED_NONE")
            continue
        require(len(fields) >= 4, "FORMAT")
        line_no = number(fields[1], len(lines))
        value = fields[3].replace("_", " ")
        try:
            unit = amount_witness(lines, role, fields) if packet["revision"] == 3 else None
            key, row = parse_line(lines, role, fields[:-2])
            row["unit"] = unit
            labels = fields[-2].split("/")
            require(len(labels) == 2, "ASSET_ENCODING")
            asset_id, grade = labels if role == "a" else labels[::-1]
            idx, colon, proof = fields[-1].partition(":")
            require(colon, "CONTEXT")
            context_no = number(idx, len(lines))
            quote = proof.replace("_", " ")
            start = quoted(lines[context_no - 1], quote, proof)
            require(quote.strip(), "CONTEXT")
            row.update(
                asset=asset_id,
                baseline=grade,
                context=span(lines, context_no, start, quote),
                context_line=context_no,
            )
            if row not in rows[key]:
                rows[key].append(row)
        except (IndexError, ValueError) as e:
            require(value.strip() and value in lines[line_no - 1], "UNBOUND_INVALID")
            errors[line_no, value].append([role, str(e)])
    return rows


def name_anchor(row, who):
    ctx = row["context"]
    require(ctx["quote"].count(who) == 1, "AMBIGUOUS_NAME")
    return row["context_line"], ctx["span"][0] + ctx["quote"].index(who)
